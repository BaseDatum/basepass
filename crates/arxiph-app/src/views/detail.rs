// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Item detail & full 7-type editor inspector (`"workspace/detail"`):
//! - `44x44 pt` monogram header (`components::monogram_avatar`), Space Grotesk title, desktop
//!   `"Open & fill"` primary Faience CTA (Owner Ruling #3), Favorite toggle, Trash/Restore +
//!   permanent Purge (`G13`)
//! - Grouped recessed `components::FieldCard` containers (`k.c.bg_base` inside `k.c.layer_01`)
//!   with `92 pt` labeled `FieldRow`s, hairline dividers, inline mockup TOTP row inside Card 1
//!   (`totp_well::inline_row`, `G25`), and shared `micro_action_btn` + `strength_bar` (`§4.4`)
//! - Character-class password syntax coloring (`ext.secret_alpha`, `ext.secret_digit`,
//!   `ext.secret_symbol`, `ext.secret_mono`) via `rune::rich` + `rune::Span`
//! - Expandable Password History card backed by Private Base `privatebase_col_history` (`G13`)
//! - Complete 7-item-type editor (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey` with
//!   Ed25519/ECDSA P-256 keygen, `ApiCredential`, `Passkey`) bound to `§4.5` `DetailDraft` (`G02`)

use std::path::Path;

use arxiph_core::item::{CustomFieldValue, ItemContent, VaultItem};
use arxiph_core::passkey::{PasskeyAlgorithm, StoredPasskey};
use arxiph_core::strength::StrengthScore;
use arxiph_core::uri::MatchMode;
use arxiph_crypto::ItemType;
use arxiph_crypto::secret::ExposeSecret;
use arxiph_ssh::git::render_git_ssh_signing_config;
use arxiph_ssh::keys::{SshKeygenAlgorithm, generate_ssh_keypair};
use arxiph_theme::{ArxiphExt, Kit, brand, icons};
use rune::{Color, El, LiveRegion, ScrollSpec, Span, TextEdit, Tx, col, el, rich, row, text};
use rune_kit_core::{
    Button, ButtonVariant, ControlSize, Field, IconButton, IconButtonVariant, TextArea, TextInput,
};

use crate::state::{
    AppState, NavSection, SettingsSection, ZeroizingVaultState, item_type_short_label,
};
use crate::views::components::field_card::{micro_action_btn, strength_bar};
use crate::views::components::{
    AvatarSize, FieldCard, FieldRow, PillTone, monogram_avatar, status_pill, tag_chips_row,
};
use crate::worker::WorkerCommand;

/// Fixed mask rendered when a secret well is concealed (never leaks secret length or bytes).
pub const CONCEALED_MASK: &str = "••••••••••••";

/// Rendering style for a revealed secret field.
///
/// Only actual passwords and passphrases use character-class digit/symbol colouring; keys,
/// certificates, PEM blocks, recovery codes, notes, card numbers, and tokens render in plain
/// monospace text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretDisplayMode {
    Password,
    PlainMono,
}

/// Returns `true` when a secret field should use the stacked header-row + full-width multi-line
/// block layout once revealed so action buttons never overlap long or multi-line key/note text.
#[must_use]
pub(crate) fn is_multiline_secret_field(field_name: &str, value: &str) -> bool {
    matches!(field_name, "private-key" | "note-body") || value.contains('\n') || value.len() > 64
}

/// Build a meaningful default title for a newly created or generated SSH key.
///
/// Uses the key comment when non-empty; otherwise formats `"SSH key · <algorithm> · <YYYY-MM-DD>"`.
#[must_use]
pub(crate) fn default_ssh_key_title(
    algorithm: Option<&str>,
    comment: Option<&str>,
    unix_ms: u64,
) -> String {
    if let Some(c) = comment.map(str::trim).filter(|c| !c.is_empty()) {
        return c.to_owned();
    }
    let effective_ms = if unix_ms > 0 {
        unix_ms
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
    };
    let date = format_iso_date(effective_ms);
    match algorithm.filter(|a| !a.is_empty()) {
        Some(alg) => format!("SSH key · {alg} · {date}"),
        None => format!("SSH key · {date}"),
    }
}

/// Returns `true` if `title` is empty or still an auto-generated SSH key placeholder that should
/// update when the user generates a keypair or enters a comment.
fn is_default_ssh_key_title(title: &str) -> bool {
    let t = title.trim();
    t.is_empty() || t == "Untitled SSH Key" || t.starts_with("SSH key · ")
}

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
pub fn build_password_spans(secret: &str, ext: &ArxiphExt) -> Vec<Span> {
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
pub fn view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) -> El {
    let Some(item) = &unlocked.selected_item else {
        return empty_detail_view(unlocked, k, ext);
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
            320.0,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .pt(14.0)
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

/// Returns `true` when the vault has zero non-trashed items (freshly onboarded empty vault).
#[must_use]
pub(crate) fn vault_has_no_active_items(unlocked: &ZeroizingVaultState) -> bool {
    unlocked.items.iter().all(|e| e.metadata.is_deleted())
}

/// Guiding empty-state card rendered when the unlocked vault has zero active items (Step 7 of
/// onboarding) across desktop, tablet, and phone layouts.
#[must_use]
pub(crate) fn empty_vault_guide(compact: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let mark_size = if compact { 48.0 } else { 56.0 };
    let btn_size = if compact {
        ControlSize::Large
    } else {
        ControlSize::Regular
    };

    let new_login_btn = Button::new("New login")
        .variant(ButtonVariant::Contrast)
        .control_size(btn_size)
        .icon(&icons::raw::PLUS)
        .press_on_return(true)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            crate::views::workspace::create_new_vault_item_of_type(s, ItemType::Login, tx);
            if compact {
                s.responsive.open_detail();
            }
        })
        .build(k)
        .key("empty-guide/new-login-btn");

    let gen_btn = Button::new("Generate password")
        .variant(ButtonVariant::Outline)
        .control_size(btn_size)
        .icon(&icons::raw::KEY_ROUND)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.select_nav(NavSection::Generator);
            tx.announce("Opened password generator", LiveRegion::Polite);
        })
        .build(k)
        .key("empty-guide/generate-password-btn");

    let import_btn = Button::new("Import")
        .variant(ButtonVariant::Outline)
        .control_size(btn_size)
        .icon(&icons::raw::DOWNLOAD)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.set_settings_section(SettingsSection::ImportExport);
            tx.announce("Opened Import & Export", LiveRegion::Polite);
        })
        .build(k)
        .key("empty-guide/import-btn");

    let actions = if compact {
        col()
            .key("empty-guide/actions")
            .w_full()
            .max_w(280.0)
            .gap(8.0)
            .pt(6.0)
            .child(new_login_btn.w_full())
            .child(gen_btn.w_full())
            .child(import_btn.w_full())
    } else {
        row()
            .key("empty-guide/actions")
            .flex_wrap()
            .justify_center()
            .items_center()
            .gap(8.0)
            .pt(8.0)
            .child(new_login_btn)
            .child(gen_btn)
            .child(import_btn)
    };

    let card_border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    col()
        .key("workspace/empty-guide")
        .w_full()
        .max_w(440.0)
        .px(if compact { 18.0 } else { 28.0 })
        .py(if compact { 22.0 } else { 28.0 })
        .radius(14.0)
        .fill(k.c.layer_01)
        .border(1.0, card_border)
        .items_center()
        .gap(10.0)
        .child(
            brand::mark_l(k.dark, mark_size)
                .key("detail/empty-icon")
                .a11y_hidden(),
        )
        .child(
            text("Your encrypted vault is ready")
                .key("detail/empty-title")
                .role("heading")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .align(rune::Align::Center)
                .wrap()
                .w_full(),
        )
        .child(
            text("Add your first login, generate a strong password, or import an existing vault. Everything stays local and end-to-end encrypted.")
                .key("detail/empty-desc")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .align(rune::Align::Center)
                .wrap()
                .w_full()
                .max_w(360.0),
        )
        .child(actions)
}

fn empty_detail_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let inner = if vault_has_no_active_items(unlocked) {
        empty_vault_guide(false, k, ext)
    } else {
        col()
            .key("detail/empty-copy")
            .items_center()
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
                    .align(rune::Align::Center)
                    .wrap()
                    .max_w(320.0),
            )
    };

    col()
        .key("detail/empty")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .radial_gradient(
            [0.92, 0.04],
            320.0,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(
            col()
                .key("detail/empty-body")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .center()
                .padding(32.0)
                .child(inner),
        )
}

fn detail_header(
    unlocked: &ZeroizingVaultState,
    item: &VaultItem,
    editing: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let subtitle = format!(
        "{} · {} · rev {}",
        item_type_short_label(item.metadata.item_type),
        unlocked.vault_name,
        item.metadata.rev
    );
    let item_id = item.metadata.id;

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
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.cancel_detail_edit(tx))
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
    } else if item.metadata.is_deleted() {
        actions = actions
            .child(
                Button::new("Restore")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::REFRESH_CW)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.trash_or_restore_selected(tx))
                    .build(k)
                    .key("detail/restore-btn")
                    .radius(8.0),
            )
            .child(
                Button::new("Purge Permanently")
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::TRASH)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        let now = s.clock;
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::PurgeItem { item_id });
                            tx.announce("Permanently purging trashed item", LiveRegion::Polite);
                        } else if let Some(u) = s.unlocked_mut() {
                            u.items.retain(|e| e.metadata.id != item_id);
                            u.item_cache.remove(&item_id);
                            u.selected_id = None;
                            u.selected_item = None;
                            u.recompute_filtered();
                            u.set_toast("Item permanently purged", now, tx);
                        }
                    })
                    .build(k)
                    .key("detail/purge-btn")
                    .radius(8.0),
            );
    } else {
        let favorite = item.metadata.favorite;
        let fav_label = if favorite {
            "Remove from Favorites"
        } else {
            "Add to Favorites"
        };
        let mut fav_btn = IconButton::new(if favorite {
            &icons::raw::STAR_FILLED
        } else {
            &icons::raw::STAR
        })
        .variant(IconButtonVariant::GhostMuted)
        .pressed(favorite);
        if favorite {
            // Keep the toggle's pressed a11y state but drop the active wash: the favorited
            // state reads from the gold filled star alone.
            let gold = ext.favorite;
            fav_btn = fav_btn.skin_with(move |mut s| {
                s.fill = Color::TRANSPARENT;
                s.icon = gold;
                s.icon_hover = Some(gold);
                s.icon_pressed = Some(gold);
                s
            });
        }
        actions = actions
            .child(
                fav_btn
                    .label(fav_label)
                    .help(fav_label)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.toggle_selected_favorite(tx))
                    .build(k)
                    .key("detail/fav-btn"),
            )
            .child(
                IconButton::new(&icons::raw::TRASH)
                    .variant(IconButtonVariant::GhostDanger)
                    .label("Move to Trash")
                    .help("Move to Trash")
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

        if crate::contacts_dispatch::is_contact_shareable(item.metadata.item_type) {
            // Icon-only like Favorite/Trash: the header row has no room for another labelled
            // button at 2x text scale.
            actions = actions.child(
                IconButton::new(&icons::raw::USERS)
                    .variant(IconButtonVariant::GhostMuted)
                    .label("Share with contact…")
                    .help("Share with contact…")
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        crate::contacts_dispatch::open_share_for_item(s, item_id, tx);
                    })
                    .build(k)
                    .key("detail/share-contact-btn"),
            );
        }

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
    ext: &ArxiphExt,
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
                    SecretDisplayMode::Password,
                    unlocked.selected_password_strength,
                    k,
                    ext,
                ));
            }
            // G25: Render inline mockup TOTP row inside Card 1 of the Login inspector.
            if let Some(totp) = &login.totp {
                cred_rows.push(crate::views::totp_well::inline_row(
                    unlocked, totp, k, ext, layer,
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
            if !login.passkeys.is_empty() {
                stack = stack.child(passkeys_card(&login.passkeys, k, ext));
            }
            stack = stack.child(password_history_card(unlocked, item.metadata.id, k, ext));
        }
        ItemContent::SecureNote(note) => {
            let rows = vec![secret_field_row(
                "note-body",
                "note",
                note.body.expose_secret(),
                unlocked.revealed_fields.contains("note-body"),
                SecretDisplayMode::PlainMono,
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
            if let Some(brand_val) = &card.brand {
                let brand_str = format!("{brand_val:?}");
                rows.push(plain_field_row("card-brand", "brand", &brand_str, None, k));
            }
            if let Some(number) = &card.number {
                rows.push(secret_field_row(
                    "card-number",
                    "card number",
                    number.expose_secret(),
                    unlocked.revealed_fields.contains("card-number"),
                    SecretDisplayMode::PlainMono,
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
                    SecretDisplayMode::PlainMono,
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
                    SecretDisplayMode::PlainMono,
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(billing) = &card.billing_address {
                rows.push(plain_field_row("card-billing", "billing", billing, None, k));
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
            if let Some(company) = &id.company {
                rows.push(plain_field_row("company", "company", company, None, k));
            }
            if let Some(email) = &id.email {
                rows.push(plain_field_row("email", "email", email, None, k));
            }
            if let Some(phone) = &id.phone {
                rows.push(plain_field_row("phone", "phone", phone, None, k));
            }
            let addr_parts: Vec<&str> = [
                id.address1.as_deref(),
                id.city.as_deref(),
                id.state.as_deref(),
                id.postal_code.as_deref(),
                id.country.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect();
            if !addr_parts.is_empty() {
                let formatted_addr = addr_parts.join(", ");
                rows.push(plain_field_row(
                    "address",
                    "address",
                    &formatted_addr,
                    None,
                    k,
                ));
            }
            if let Some(dob) = &id.birth_date {
                rows.push(plain_field_row("birth-date", "birth date", dob, None, k));
            }
            if let Some(ssn) = &id.ssn {
                rows.push(secret_field_row(
                    "ssn",
                    "national id",
                    ssn.expose_secret(),
                    unlocked.revealed_fields.contains("ssn"),
                    SecretDisplayMode::PlainMono,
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
                    SecretDisplayMode::PlainMono,
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(license) = &id.license_number {
                rows.push(secret_field_row(
                    "license",
                    "license",
                    license.expose_secret(),
                    unlocked.revealed_fields.contains("license"),
                    SecretDisplayMode::PlainMono,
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
                    SecretDisplayMode::PlainMono,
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
                    SecretDisplayMode::Password,
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(comment) = &ssh.comment {
                rows.push(plain_field_row("ssh-comment", "comment", comment, None, k));
            }
            if !ssh.public_key.trim().is_empty() {
                let pub_key = ssh.public_key.clone();
                rows.push(
                    FieldRow::new(
                        "detail/field/ssh-git-config",
                        "git signing",
                        text("Configure Git commit & tag SSHSIG signing with this key")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .wrap(),
                    )
                    .trailing(micro_action_btn(
                        "detail/field/ssh-git-config/copy-btn",
                        "Copy Git Config",
                        "Copy ~/.gitconfig SSH signing snippet",
                        k,
                        move |_s: &mut AppState, tx: &mut Tx| {
                            let snippet = render_git_ssh_signing_config(
                                &pub_key,
                                Path::new("~/.ssh/allowed_signers"),
                                None,
                            );
                            tx.copy(snippet);
                            tx.announce("Copied Git SSH signing config", LiveRegion::Polite);
                        },
                    ))
                    .build(k),
                );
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
            if let Some(endpoint) = &api.endpoint {
                rows.push(uri_field_row(
                    "endpoint", "endpoint", endpoint, false, k, ext,
                ));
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
                SecretDisplayMode::PlainMono,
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
                    SecretDisplayMode::PlainMono,
                    None,
                    k,
                    ext,
                ));
            }
            if !api.scopes.is_empty() {
                let scopes_joined = api.scopes.join(", ");
                rows.push(plain_field_row(
                    "api-scopes",
                    "scopes",
                    &scopes_joined,
                    None,
                    k,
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
                    SecretDisplayMode::PlainMono,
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

    // Sealed BlobRef attachments card + zero-disk preview modal + Download + Keep Offline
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

/// Expandable Password History card backed by Private Base `privatebase_col_history` (`G13`).
fn password_history_card(
    unlocked: &ZeroizingVaultState,
    item_id: arxiph_core::ids::ItemId,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = FieldCard::new("detail/password-history-card")
        .title("Password History")
        .gap(8.0)
        .child(
            row()
                .key("detail/history-head")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text("Previous password versions tracked automatically in Private Base column history.")
                        .key("detail/history-desc")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new("Load History")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::CLOCK)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::LoadPasswordHistory { item_id });
                                tx.announce("Loading password history", LiveRegion::Polite);
                            }
                        })
                        .build(k)
                        .key("detail/history-load-btn"),
                ),
        );

    for (idx, snap) in unlocked.password_history.iter().enumerate() {
        let reveal_slug = format!("history-{idx}");
        let revealed = unlocked.revealed_fields.contains(&reveal_slug);
        let date_str = format_unix_date(snap.hlc_physical_ms);
        let copy_pw = snap.password.expose_secret().to_owned();
        let display_val = if revealed {
            copy_pw.clone()
        } else {
            CONCEALED_MASK.to_owned()
        };

        card = card.child(
            row()
                .key(format!("detail/history-row/{idx}"))
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    col()
                        .key(format!("detail/history-copy/{idx}"))
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(display_val)
                                .key(format!("detail/history-val/{idx}"))
                                .font(ext.secret_mono)
                                .color(if revealed {
                                    ext.secret_alpha
                                } else {
                                    k.c.text_muted
                                })
                                .truncate(),
                        )
                        .child(
                            text(format!("Saved {date_str}"))
                                .key(format!("detail/history-date/{idx}"))
                                .font(ext.item_subtitle)
                                .color(k.c.text_faint),
                        ),
                )
                .child(
                    row()
                        .key(format!("detail/history-actions/{idx}"))
                        .gap(4.0)
                        .items_center()
                        .child(micro_action_btn(
                            format!("detail/history-reveal/{idx}"),
                            if revealed { "Hide" } else { "Show" },
                            if revealed {
                                "Hide historical password"
                            } else {
                                "Show historical password"
                            },
                            k,
                            move |s: &mut AppState, _tx: &mut Tx| {
                                s.toggle_reveal_field(&reveal_slug);
                            },
                        ))
                        .child(micro_action_btn(
                            format!("detail/history-copy-btn/{idx}"),
                            "Copy",
                            "Copy historical password",
                            k,
                            move |s: &mut AppState, tx: &mut Tx| {
                                s.copy_secret_value("Previous password", &copy_pw, tx);
                            },
                        ))
                        .child(micro_action_btn(
                            format!("detail/history-restore-btn/{idx}"),
                            "Restore",
                            "Restore this password as current",
                            k,
                            move |s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::RestorePasswordHistory {
                                        item_id,
                                        version_index: idx,
                                    });
                                    tx.announce(
                                        "Restoring previous password version",
                                        LiveRegion::Polite,
                                    );
                                }
                            },
                        )),
                ),
        );
    }

    card.build(k, ext)
}

/// Complete 7-item-type editor bound to every `§4.5` `DetailDraft` field (`G02`).
fn editor_body(unlocked: &ZeroizingVaultState, _item: &VaultItem, k: &Kit, ext: &ArxiphExt) -> El {
    let draft = &unlocked.detail_draft;
    let kind = draft.item_type;

    let mut card = FieldCard::new("detail/editor-card")
        .title(format!("Edit {}", item_type_short_label(kind)))
        .gap(12.0)
        .child(edit_text_field(
            "detail/edit-title",
            "Title",
            "Item title",
            &draft.title_edit,
            false,
            k,
            |s| s.unlocked_mut().map(|u| &mut u.detail_draft.title_edit),
        ));

    match kind {
        ItemType::Login => {
            card = card
                .child(edit_text_field(
                    "detail/edit-username",
                    "Username / Email",
                    "alice@example.com",
                    &draft.username_edit,
                    false,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.username_edit),
                ))
                .child(edit_text_field(
                    "detail/edit-password",
                    "Password",
                    "Enter or generate a strong password",
                    &draft.password_edit,
                    true,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.password_edit),
                ))
                .child(edit_text_field(
                    "detail/edit-totp",
                    "Authenticator Key / otpauth:// URI",
                    "otpauth://totp/... or Base32 secret",
                    &draft.totp_secret_edit,
                    true,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.totp_secret_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-uri",
                    "Primary Website URI",
                    "https://example.com",
                    &draft.uri_edit,
                    false,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.uri_edit),
                ))
                .child(extra_uris_editor(unlocked, k, ext));
        }
        ItemType::SecureNote => {}
        ItemType::Card => {
            card = card
                .child(edit_text_field(
                    "detail/edit-cardholder",
                    "Cardholder Name",
                    "Name on card",
                    &draft.cardholder_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.cardholder_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-card-brand",
                    "Card Brand",
                    "Visa / Mastercard / Amex",
                    &draft.card_brand_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.card_brand_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-card-number",
                    "Card Number",
                    "•••• •••• •••• ••••",
                    &draft.card_number_edit,
                    true,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.card_number_edit)
                    },
                ))
                .child(
                    row()
                        .key("detail/edit-card-exp-row")
                        .w_full()
                        .gap(8.0)
                        .child(
                            el().key("detail/edit-card-exp-m-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-card-exp-month",
                                    "Exp Month (MM)",
                                    "08",
                                    &draft.card_exp_month_edit,
                                    false,
                                    k,
                                    |s| {
                                        s.unlocked_mut()
                                            .map(|u| &mut u.detail_draft.card_exp_month_edit)
                                    },
                                )),
                        )
                        .child(
                            el().key("detail/edit-card-exp-y-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-card-exp-year",
                                    "Exp Year (YYYY)",
                                    "2029",
                                    &draft.card_exp_year_edit,
                                    false,
                                    k,
                                    |s| {
                                        s.unlocked_mut()
                                            .map(|u| &mut u.detail_draft.card_exp_year_edit)
                                    },
                                )),
                        ),
                )
                .child(
                    row()
                        .key("detail/edit-card-codes-row")
                        .w_full()
                        .gap(8.0)
                        .child(
                            el().key("detail/edit-card-cvv-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-card-cvv",
                                    "Security Code (CVV)",
                                    "•••",
                                    &draft.card_cvv_edit,
                                    true,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.card_cvv_edit),
                                )),
                        )
                        .child(
                            el().key("detail/edit-card-pin-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-card-pin",
                                    "Card PIN",
                                    "••••",
                                    &draft.card_pin_edit,
                                    true,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.card_pin_edit),
                                )),
                        ),
                )
                .child(edit_text_field(
                    "detail/edit-card-billing",
                    "Billing Address",
                    "Street, City, Postal Code",
                    &draft.card_billing_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.card_billing_edit)
                    },
                ));
        }
        ItemType::Identity => {
            card = card
                .child(
                    row()
                        .key("detail/edit-id-name-row")
                        .w_full()
                        .gap(8.0)
                        .child(el().key("detail/edit-id-title-wrap").w(84.0).child(
                            edit_text_field(
                                "detail/edit-id-title",
                                "Prefix",
                                "Dr.",
                                &draft.id_title_edit,
                                false,
                                k,
                                |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_title_edit),
                            ),
                        ))
                        .child(
                            el().key("detail/edit-id-first-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-first",
                                    "First Name",
                                    "First",
                                    &draft.id_first_edit,
                                    false,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_first_edit),
                                )),
                        )
                        .child(
                            el().key("detail/edit-id-middle-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-middle",
                                    "Middle",
                                    "Middle",
                                    &draft.id_middle_edit,
                                    false,
                                    k,
                                    |s| {
                                        s.unlocked_mut().map(|u| &mut u.detail_draft.id_middle_edit)
                                    },
                                )),
                        )
                        .child(
                            el().key("detail/edit-id-last-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-last",
                                    "Last Name",
                                    "Last",
                                    &draft.id_last_edit,
                                    false,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_last_edit),
                                )),
                        ),
                )
                .child(edit_text_field(
                    "detail/edit-id-company",
                    "Company",
                    "Organization",
                    &draft.id_company_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.id_company_edit)
                    },
                ))
                .child(
                    row()
                        .key("detail/edit-id-contact-row")
                        .w_full()
                        .gap(8.0)
                        .child(
                            el().key("detail/edit-id-email-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-email",
                                    "Email",
                                    "person@example.com",
                                    &draft.id_email_edit,
                                    false,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_email_edit),
                                )),
                        )
                        .child(
                            el().key("detail/edit-id-phone-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-phone",
                                    "Phone",
                                    "+1 555 0100",
                                    &draft.id_phone_edit,
                                    false,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_phone_edit),
                                )),
                        ),
                )
                .child(edit_text_field(
                    "detail/edit-id-address1",
                    "Street Address",
                    "123 Main St",
                    &draft.id_address1_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.id_address1_edit)
                    },
                ))
                .child(
                    row()
                        .key("detail/edit-id-city-row")
                        .w_full()
                        .gap(8.0)
                        .child(
                            el().key("detail/edit-id-city-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-city",
                                    "City",
                                    "City",
                                    &draft.id_city_edit,
                                    false,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_city_edit),
                                )),
                        )
                        .child(
                            el().key("detail/edit-id-state-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-state",
                                    "State / Region",
                                    "State",
                                    &draft.id_state_edit,
                                    false,
                                    k,
                                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_state_edit),
                                )),
                        )
                        .child(el().key("detail/edit-id-postal-wrap").w(110.0).child(
                            edit_text_field(
                                "detail/edit-id-postal",
                                "Postal Code",
                                "94107",
                                &draft.id_postal_edit,
                                false,
                                k,
                                |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_postal_edit),
                            ),
                        )),
                )
                .child(
                    row()
                        .key("detail/edit-id-country-row")
                        .w_full()
                        .gap(8.0)
                        .child(
                            el().key("detail/edit-id-country-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-country",
                                    "Country",
                                    "Country",
                                    &draft.id_country_edit,
                                    false,
                                    k,
                                    |s| {
                                        s.unlocked_mut()
                                            .map(|u| &mut u.detail_draft.id_country_edit)
                                    },
                                )),
                        )
                        .child(
                            el().key("detail/edit-id-dob-wrap")
                                .grow(1.0)
                                .min_w(0.0)
                                .child(edit_text_field(
                                    "detail/edit-id-dob",
                                    "Birth Date",
                                    "YYYY-MM-DD",
                                    &draft.id_birth_date_edit,
                                    false,
                                    k,
                                    |s| {
                                        s.unlocked_mut()
                                            .map(|u| &mut u.detail_draft.id_birth_date_edit)
                                    },
                                )),
                        ),
                )
                .child(edit_text_field(
                    "detail/edit-id-ssn",
                    "National ID / SSN",
                    "Concealed government ID",
                    &draft.id_ssn_edit,
                    true,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.id_ssn_edit),
                ))
                .child(edit_text_field(
                    "detail/edit-id-passport",
                    "Passport Number",
                    "Concealed passport number",
                    &draft.id_passport_edit,
                    true,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.id_passport_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-id-license",
                    "Driver's License",
                    "Concealed license number",
                    &draft.id_license_edit,
                    true,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.id_license_edit)
                    },
                ));
        }
        ItemType::SshKey => {
            let keygen_bar = row()
                .key("detail/edit-ssh-keygen-row")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    Button::new("Generate Ed25519 Keypair")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::SPARKLES)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            populate_generated_ssh_key(s, SshKeygenAlgorithm::Ed25519, tx);
                        })
                        .build(k)
                        .key("detail/edit-ssh-gen-ed25519"),
                )
                .child(
                    Button::new("Generate ECDSA P-256")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::KEY_ROUND)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            populate_generated_ssh_key(s, SshKeygenAlgorithm::EcdsaP256, tx);
                        })
                        .build(k)
                        .key("detail/edit-ssh-gen-p256"),
                );

            card = card
                .child(keygen_bar)
                .child(edit_text_field(
                    "detail/edit-ssh-comment",
                    "Comment",
                    "alice@workstation",
                    &draft.ssh_comment_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.ssh_comment_edit)
                    },
                ))
                .child(
                    Field::new()
                        .label("Private Key (OpenSSH PEM)")
                        .control(
                            TextArea::new(&draft.ssh_private_key_edit)
                                .secure()
                                .rows(5)
                                .width(None)
                                .label("Private Key")
                                .placeholder("-----BEGIN OPENSSH PRIVATE KEY-----")
                                .return_inserts_newline(true)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.detail_draft.ssh_private_key_edit)
                                })
                                .build(k)
                                .key("detail/edit-ssh-private"),
                        )
                        .build(k)
                        .key("detail/edit-ssh-private-field"),
                )
                .child(edit_text_field(
                    "detail/edit-ssh-public",
                    "Public Key (OpenSSH)",
                    "ssh-ed25519 AAAA...",
                    &draft.ssh_public_key_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.ssh_public_key_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-ssh-fp",
                    "Fingerprint",
                    "SHA256:...",
                    &draft.ssh_fingerprint_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.ssh_fingerprint_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-ssh-passphrase",
                    "Optional Passphrase",
                    "Passphrase (if PEM is encrypted)",
                    &draft.ssh_passphrase_edit,
                    true,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.ssh_passphrase_edit)
                    },
                ));
        }
        ItemType::ApiCredential => {
            card = card
                .child(edit_text_field(
                    "detail/edit-api-service",
                    "Service / Provider",
                    "GitHub / Stripe / Cloudflare",
                    &draft.api_service_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.api_service_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-uri",
                    "Endpoint URL",
                    "https://api.example.com",
                    &draft.uri_edit,
                    false,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.uri_edit),
                ))
                .child(edit_text_field(
                    "detail/edit-username",
                    "Key ID / Client ID",
                    "AKIA... or pk_live_...",
                    &draft.username_edit,
                    false,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.username_edit),
                ))
                .child(edit_text_field(
                    "detail/edit-password",
                    "Primary Secret / Token",
                    "Concealed API secret",
                    &draft.password_edit,
                    true,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.password_edit),
                ))
                .child(edit_text_field(
                    "detail/edit-api-secondary",
                    "Secondary Secret (Optional)",
                    "Webhook secret / refresh token",
                    &draft.api_secondary_secret_edit,
                    true,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.api_secondary_secret_edit)
                    },
                ))
                .child(edit_text_field(
                    "detail/edit-api-scopes",
                    "Scopes (comma-separated)",
                    "read:org, write:repo",
                    &draft.api_scopes_edit,
                    false,
                    k,
                    |s| {
                        s.unlocked_mut()
                            .map(|u| &mut u.detail_draft.api_scopes_edit)
                    },
                ));
        }
        ItemType::Passkey => {
            let rp_display = draft
                .passkey_rp_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("Registered via WebAuthn / CTAP2");
            let user_display = draft
                .passkey_user_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("Discoverable passkey account");
            card = card
                .child(
                    FieldRow::new(
                        "detail/edit-pk-meta",
                        "passkey",
                        text(format!("{rp_display} · {user_display}"))
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted),
                    )
                    .build(k),
                )
                .child(edit_text_field(
                    "detail/edit-uri",
                    "Associated Website URI",
                    "https://example.com",
                    &draft.uri_edit,
                    false,
                    k,
                    |s| s.unlocked_mut().map(|u| &mut u.detail_draft.uri_edit),
                ))
                .child(extra_uris_editor(unlocked, k, ext));
        }
    }

    // Common organization fields: Folder picker, Tags, Custom Fields, and Secure Notes.
    if !unlocked.folders.is_empty() {
        let mut folder_btns = row()
            .key("detail/edit-folder-row")
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .child(
                Button::new("No Folder")
                    .variant(if draft.folder_id.is_none() {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.detail_draft.folder_id = None;
                        }
                    })
                    .build(k)
                    .key("detail/edit-folder-none"),
            );
        for folder in &unlocked.folders {
            let fid = folder.id;
            let active = draft.folder_id == Some(fid);
            folder_btns = folder_btns.child(
                Button::new(folder.name.as_str())
                    .variant(if active {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.detail_draft.folder_id = Some(fid);
                        }
                    })
                    .build(k)
                    .key(format!("detail/edit-folder/{fid}")),
            );
        }
        card = card.child(
            Field::new()
                .label("Folder")
                .control(folder_btns)
                .build(k)
                .key("detail/edit-folder-field"),
        );
    }

    card = card
        .child(edit_text_field(
            "detail/edit-tags",
            "Tags (comma-separated)",
            "work, production, 2fa",
            &draft.tags_edit,
            false,
            k,
            |s| s.unlocked_mut().map(|u| &mut u.detail_draft.tags_edit),
        ))
        .child(custom_fields_editor(unlocked, k, ext))
        .child(
            Field::new()
                .label(if kind == ItemType::SecureNote {
                    "Encrypted Note Body"
                } else {
                    "Secure Notes"
                })
                .control(
                    TextArea::new(&draft.notes_edit)
                        .rows(if kind == ItemType::SecureNote { 10 } else { 5 })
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
        );

    col()
        .key("detail/editor-body")
        .w_full()
        .px(24.0)
        .py(16.0)
        .gap(12.0)
        .child(card.build(k, ext))
}

fn edit_text_field(
    key: &'static str,
    label: &'static str,
    placeholder: &'static str,
    edit: &TextEdit,
    secure: bool,
    k: &Kit,
    accessor: impl Fn(&mut AppState) -> Option<&mut TextEdit> + 'static,
) -> El {
    let mut input = TextInput::new(edit)
        .label(label)
        .placeholder(placeholder)
        .width(None)
        .on_edit_opt(accessor);
    if secure {
        input = input.secure();
    }
    Field::new()
        .label(label)
        .control(input.build(k).key(key))
        .build(k)
        .key(format!("{key}-field"))
}

fn extra_uris_editor(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let draft = &unlocked.detail_draft;
    let mut list = col().key("detail/edit-extra-uris").w_full().gap(6.0);

    for (idx, (uri_edit, mode)) in draft.extra_uris.iter().enumerate() {
        let mode_label = match_mode_label(*mode);
        let next_mode = next_match_mode(*mode);
        list = list.child(
            row()
                .key(format!("detail/edit-extra-uri-row/{idx}"))
                .w_full()
                .gap(6.0)
                .items_center()
                .child(
                    el().key(format!("detail/edit-extra-uri-wrap/{idx}"))
                        .grow(1.0)
                        .min_w(0.0)
                        .child(
                            TextInput::new(uri_edit)
                                .label(format!("Additional URI {}", idx + 1))
                                .placeholder("https://subdomain.example.com")
                                .width(None)
                                .on_edit_opt(move |s: &mut AppState| {
                                    s.unlocked_mut().and_then(|u| {
                                        u.detail_draft.extra_uris.get_mut(idx).map(|(e, _)| e)
                                    })
                                })
                                .build(k)
                                .key(format!("detail/edit-extra-uri/{idx}")),
                        ),
                )
                .child(
                    Button::new(mode_label)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .help("Cycle URI match mode")
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut()
                                && let Some((_, m)) = u.detail_draft.extra_uris.get_mut(idx)
                            {
                                *m = next_mode;
                            }
                        })
                        .build(k)
                        .key(format!("detail/edit-extra-uri-mode/{idx}")),
                )
                .child(
                    IconButton::new(&icons::raw::X)
                        .variant(IconButtonVariant::GhostDanger)
                        .control_size(ControlSize::Small)
                        .label("Remove URI")
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut()
                                && idx < u.detail_draft.extra_uris.len()
                            {
                                u.detail_draft.extra_uris.remove(idx);
                            }
                        })
                        .build(k)
                        .key(format!("detail/edit-extra-uri-rm/{idx}")),
                ),
        );
    }

    list = list.child(
        row().key("detail/edit-extra-uri-add-row").child(
            Button::new("Add Additional URI")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::PLUS)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.detail_draft
                            .extra_uris
                            .push((TextEdit::new(String::new()), MatchMode::Domain));
                    }
                })
                .build(k)
                .key("detail/edit-extra-uri-add-btn"),
        ),
    );

    let _ = ext;
    list
}

fn custom_fields_editor(unlocked: &ZeroizingVaultState, k: &Kit, _ext: &ArxiphExt) -> El {
    let draft = &unlocked.detail_draft;
    let mut list = col().key("detail/edit-custom-fields").w_full().gap(6.0);

    for (idx, (name_edit, val_edit, is_hidden)) in draft.custom_fields.iter().enumerate() {
        let mut val_input = TextInput::new(val_edit)
            .label(format!("Custom field {} value", idx + 1))
            .placeholder("Value")
            .width(None)
            .on_edit_opt(move |s: &mut AppState| {
                s.unlocked_mut()
                    .and_then(|u| u.detail_draft.custom_fields.get_mut(idx).map(|(_, v, _)| v))
            });
        if *is_hidden {
            val_input = val_input.secure();
        }

        list = list.child(
            row()
                .key(format!("detail/edit-cf-row/{idx}"))
                .w_full()
                .gap(6.0)
                .items_center()
                .child(
                    el().key(format!("detail/edit-cf-name-wrap/{idx}"))
                        .w(140.0)
                        .child(
                            TextInput::new(name_edit)
                                .label(format!("Custom field {} name", idx + 1))
                                .placeholder("Field name")
                                .width(None)
                                .on_edit_opt(move |s: &mut AppState| {
                                    s.unlocked_mut().and_then(|u| {
                                        u.detail_draft.custom_fields.get_mut(idx).map(|(n, _, _)| n)
                                    })
                                })
                                .build(k)
                                .key(format!("detail/edit-cf-name/{idx}")),
                        ),
                )
                .child(
                    el().key(format!("detail/edit-cf-val-wrap/{idx}"))
                        .grow(1.0)
                        .min_w(0.0)
                        .child(val_input.build(k).key(format!("detail/edit-cf-val/{idx}"))),
                )
                .child(
                    Button::new(if *is_hidden { "Hidden" } else { "Text" })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut()
                                && let Some((_, _, hidden)) =
                                    u.detail_draft.custom_fields.get_mut(idx)
                            {
                                *hidden = !*hidden;
                            }
                        })
                        .build(k)
                        .key(format!("detail/edit-cf-kind/{idx}")),
                )
                .child(
                    IconButton::new(&icons::raw::X)
                        .variant(IconButtonVariant::GhostDanger)
                        .control_size(ControlSize::Small)
                        .label("Remove custom field")
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut()
                                && idx < u.detail_draft.custom_fields.len()
                            {
                                u.detail_draft.custom_fields.remove(idx);
                            }
                        })
                        .build(k)
                        .key(format!("detail/edit-cf-rm/{idx}")),
                ),
        );
    }

    list = list.child(
        row().key("detail/edit-cf-add-row").child(
            Button::new("Add Custom Field")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::PLUS)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.detail_draft.custom_fields.push((
                            TextEdit::new(String::new()),
                            TextEdit::new(String::new()),
                            false,
                        ));
                    }
                })
                .build(k)
                .key("detail/edit-cf-add-btn"),
        ),
    );

    list
}

fn populate_generated_ssh_key(state: &mut AppState, algorithm: SshKeygenAlgorithm, tx: &mut Tx) {
    let now = state.clock;
    let unix_ms = u64::try_from(tx.unix_ms()).unwrap_or(0);
    let Some(u) = state.unlocked_mut() else {
        return;
    };
    let comment_raw = u.detail_draft.ssh_comment_edit.text.trim().to_owned();
    let comment_opt = (!comment_raw.is_empty()).then_some(comment_raw.as_str());
    let alg_slug = match algorithm {
        SshKeygenAlgorithm::Ed25519 => "ed25519",
        SshKeygenAlgorithm::EcdsaP256 => "ecdsa-p256",
        SshKeygenAlgorithm::EcdsaP384 => "ecdsa-p384",
    };
    let now_ms = if unix_ms > 0 {
        unix_ms
    } else {
        u.totp_now_unix_secs.saturating_mul(1_000)
    };
    match generate_ssh_keypair(algorithm, comment_opt) {
        Ok(generated) => {
            u.detail_draft
                .ssh_private_key_edit
                .replace_text(generated.private_key.expose_secret().to_owned());
            u.detail_draft
                .ssh_public_key_edit
                .replace_text(generated.public_key);
            u.detail_draft
                .ssh_fingerprint_edit
                .replace_text(generated.fingerprint);
            if is_default_ssh_key_title(&u.detail_draft.title_edit.text) {
                let suggested = default_ssh_key_title(Some(alg_slug), comment_opt, now_ms);
                u.detail_draft.title_edit.replace_text(suggested);
                tx.focus("detail/edit-title", true);
            }
            u.set_toast("Generated new SSH keypair", now, tx);
        }
        Err(err) => {
            u.set_toast(format!("SSH keygen failed: {err}"), now, tx);
        }
    }
}

const fn match_mode_label(mode: MatchMode) -> &'static str {
    match mode {
        MatchMode::Domain => "Domain",
        MatchMode::Host => "Host",
        MatchMode::StartsWith => "Starts With",
        MatchMode::Exact => "Exact",
        MatchMode::RegularExpression => "Regex",
        MatchMode::Never => "Never",
    }
}

const fn next_match_mode(mode: MatchMode) -> MatchMode {
    match mode {
        MatchMode::Domain => MatchMode::Host,
        MatchMode::Host => MatchMode::StartsWith,
        MatchMode::StartsWith => MatchMode::Exact,
        MatchMode::Exact => MatchMode::RegularExpression,
        MatchMode::RegularExpression => MatchMode::Never,
        MatchMode::Never => MatchMode::Domain,
    }
}

/// Assemble a recessed `FieldCard` whose child rows are separated by crisp `1 pt` hairlines.
fn build_divided_card(
    key: &str,
    title: Option<&str>,
    rows: Vec<El>,
    k: &Kit,
    ext: &ArxiphExt,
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

    let copy_btn = micro_action_btn(
        format!("{row_key}/copy-btn"),
        "Copy",
        format!("Copy {label}"),
        k,
        move |s: &mut AppState, tx: &mut Tx| {
            s.copy_secret_value(&copy_label, &copy_val, tx);
        },
    );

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
    ext: &ArxiphExt,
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
        .trailing(micro_action_btn(
            format!("{row_key}/copy-btn"),
            "Copy",
            format!("Copy {label}"),
            k,
            move |s: &mut AppState, tx: &mut Tx| {
                s.copy_secret_value(&copy_label, &copy_uri, tx);
            },
        ))
        .build(k)
}

/// Concealed/revealed secret inspector row inside a `FieldCard`.
///
/// - Passwords and passphrases (`SecretDisplayMode::Password`) use character-class syntax
///   highlighting (`build_password_spans`).
/// - Keys, certificates, PEM blocks, notes, recovery codes, card numbers, and tokens
///   (`SecretDisplayMode::PlainMono`) render in plain monospace without digit/symbol colouring.
/// - Multi-line revealed secrets place Hide/Copy buttons in a dedicated header row above a
///   full-width wrapped monospace block so buttons never overlap key or note text.
#[allow(clippy::too_many_arguments)]
fn secret_field_row(
    field_name: &str,
    label: &str,
    secret_plaintext: &str,
    revealed: bool,
    mode: SecretDisplayMode,
    strength: Option<StrengthScore>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let row_key = format!("detail/field/{field_name}");
    let reveal_name = field_name.to_owned();
    let copy_label = label.to_owned();
    let copy_secret = secret_plaintext.to_owned();
    let multiline = is_multiline_secret_field(field_name, secret_plaintext);

    let secret_el = if revealed {
        match mode {
            SecretDisplayMode::Password => {
                let spans = build_password_spans(secret_plaintext, ext);
                rich(secret_plaintext, spans)
                    .key(format!("{row_key}/text"))
                    .font(ext.secret_mono)
                    .color(ext.secret_alpha)
                    .selectable(true)
                    .wrap_anywhere()
                    .shrink()
                    .min_w(0.0)
                    .w_full()
            }
            SecretDisplayMode::PlainMono => text(secret_plaintext)
                .key(format!("{row_key}/text"))
                .font(ext.secret_mono)
                .color(k.c.text_base)
                .selectable(true)
                .wrap_anywhere()
                .shrink()
                .min_w(0.0)
                .w_full(),
        }
    } else {
        text(CONCEALED_MASK)
            .key(format!("{row_key}/text"))
            .font(ext.secret_mono)
            .color(k.c.text_muted)
            .truncate()
            .shrink()
            .min_w(0.0)
            .w_full()
    };

    let reveal_btn = micro_action_btn(
        format!("{row_key}/reveal-btn"),
        if revealed { "Hide" } else { "Show" },
        if revealed {
            format!("Hide {label}")
        } else {
            format!("Reveal {label}")
        },
        k,
        move |s: &mut AppState, _tx: &mut Tx| s.toggle_reveal_field(&reveal_name),
    );

    let copy_btn = micro_action_btn(
        format!("{row_key}/copy-btn"),
        "Copy",
        format!("Copy {label}"),
        k,
        move |s: &mut AppState, tx: &mut Tx| {
            s.copy_secret_value(&copy_label, &copy_secret, tx);
        },
    );

    if revealed && multiline {
        let border = if k.is_increased_contrast() {
            k.c.border_base
        } else {
            k.c.border_muted
        };
        let header = row()
            .key(format!("{row_key}/header"))
            .w_full()
            .items_center()
            .justify_between()
            .gap(12.0)
            .child(
                text(label)
                    .key(format!("{row_key}/label"))
                    .font(k.text(rune::TextStyle::new(11.5, 400.0).lh(15.0)))
                    .color(k.c.text_faint)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                row()
                    .key(format!("{row_key}/trailing"))
                    .items_center()
                    .gap(4.0)
                    .child(reveal_btn)
                    .child(copy_btn),
            );

        let mut value_box = col()
            .key(format!("{row_key}/value"))
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(8.0)
            .radius(6.0)
            .fill(ext.surface_well)
            .border(1.0, border)
            .gap(6.0)
            .child(secret_el);

        if let Some(score) = strength {
            value_box = value_box.child(strength_bar(score, k).key(format!("{row_key}/strength")));
        }

        return col()
            .key(row_key)
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(header)
            .child(value_box);
    }

    let mut value_stack = col()
        .key(format!("{row_key}/stack"))
        .w_full()
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .gap(5.0)
        .child(secret_el);

    if let Some(score) = strength {
        value_stack = value_stack.child(strength_bar(score, k).key(format!("{row_key}/strength")));
    }

    FieldRow::new(row_key, label, value_stack)
        .trailing(reveal_btn)
        .trailing(copy_btn)
        .build(k)
}

fn passkeys_card(passkeys: &[StoredPasskey], k: &Kit, ext: &ArxiphExt) -> El {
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

fn metadata_footer(item: &VaultItem, k: &Kit, ext: &ArxiphExt) -> El {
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
    let (year, m, d) = unix_ms_to_ymd(unix_ms);
    let month = MONTH_NAMES[(m as usize).saturating_sub(1).min(11)];
    format!("{d} {month} {year}")
}

/// Format a Unix epoch millisecond timestamp as `"YYYY-MM-DD"` (UTC).
fn format_iso_date(unix_ms: u64) -> String {
    let (year, m, d) = unix_ms_to_ymd(unix_ms);
    format!("{year:04}-{m:02}-{d:02}")
}

fn unix_ms_to_ymd(unix_ms: u64) -> (i64, u64, u64) {
    let days = (unix_ms / 86_400_000) as i64;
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
    (year, m, d)
}
