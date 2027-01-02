// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Settings › Account view (Private Base optional sign-in, my handle, contact link QR,
//! directory health & security-code reset) and the Settings › Agents agent-address card.

use arxiph_core::handles::{check_claimable_by_human, display_agent_address, display_handle};
use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::ExposeSecret;
use arxiph_store::contacts::{HandleDirectoryStatus, HandlesAlarm};
use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use rune::{El, LiveRegion, Tx, col, el, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Dialog, Field, TextInput};

use crate::contacts_dispatch::{
    cancel_email_sign_in, dispatch_contacts_command, paste_email_code, resend_email_code,
    sign_in_contacts_mut, verify_typed_email_code,
};
use crate::contacts_state::{ContactsCommand, ContactsViewState, EMAIL_CODE_LEN, HandleCheckView};
use crate::contacts_strings as strings;
use crate::state::{AppState, SettingsSection, ZeroizingVaultState};
use crate::views::components::{
    PillTone, field_card, field_row, scroll_safe_disabled, status_pill,
};
use crate::views::totp_well::qr_canvas_with_prefix;

/// Render all Settings › Account cards and mount any active confirmation dialogs into `layer`.
#[must_use]
pub fn account_section(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> Vec<El> {
    let _ = state;
    let label_w = k.text_size(metrics::FIELD_LABEL_W);
    mount_account_dialogs(unlocked, compact, k, layer);
    vec![
        signin_card(unlocked, compact, label_w, SigninPlacement::Account, k, ext),
        build_handle_card(unlocked, compact, label_w, k, ext),
        build_link_card(unlocked, compact, k, ext),
        build_directory_card(unlocked, compact, label_w, k, ext),
    ]
}

/// First card in Settings › Agents showing `@<handle>-agent` (or prompting to claim a handle).
#[must_use]
pub fn agent_address_card(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let label_w = k.text_size(metrics::FIELD_LABEL_W);
    let mut card = field_card("settings/agents/agent-address-card")
        .title(strings::AGENT_ADDRESS_TITLE)
        .gap(8.0);

    if let Some(mine) = &unlocked.contacts.my_handle {
        let addr = display_agent_address(&mine.handle);
        let copy_btn = Button::new("Copy")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::COPY)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| {
                let now = s.clock;
                let value = s
                    .unlocked()
                    .and_then(|u| u.contacts.my_handle.as_ref())
                    .map(|m| display_agent_address(&m.handle));
                if let Some(v) = value {
                    tx.copy(v);
                    if let Some(u) = s.unlocked_mut() {
                        u.set_toast("Copied agent address.", now, tx);
                    }
                    tx.announce("Copied agent address", LiveRegion::Polite);
                }
            })
            .build(k)
            .key("settings/agents/agent-address-copy-btn");

        let addr_text = text(addr.clone())
            .key("settings/agents/agent-address-value")
            .font(ext.secret_mono)
            .color(k.c.text_strong)
            .selectable(true)
            .truncate()
            .w_full();

        card = card
            .child(
                field_row("settings/agents/agent-address-row", "Address", addr_text)
                    .label_width(label_w)
                    .stacked(compact)
                    .trailing(copy_btn)
                    .build(k),
            )
            .child(
                text(strings::AGENT_ADDRESS_BODY.replace("{agent}", &addr))
                    .key("settings/agents/agent-address-body")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    } else {
        card = card
            .child(
                text(strings::AGENT_ADDRESS_NEEDS_HANDLE)
                    .key("settings/agents/agent-address-needs-handle")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .key("settings/agents/agent-address-actions")
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .child(
                        Button::new(strings::BTN_CHOOSE_HANDLE)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                s.set_settings_section(SettingsSection::Account);
                                tx.announce("Opened Account settings", LiveRegion::Polite);
                            })
                            .build(k)
                            .key("settings/agents/agent-address-open-account-btn"),
                    ),
            );
    }

    card.build(k, ext)
}

/// The shared "free for now, paid later" Virtual Device notice
/// ([`arxiph_store::VIRTUAL_DEVICE_PRICING_NOTICE`]), shown wherever sign-in or the Virtual
/// Device is offered.
pub(crate) fn virtual_device_pricing_notice(key: &'static str, k: &Kit) -> El {
    text(arxiph_store::VIRTUAL_DEVICE_PRICING_NOTICE)
        .key(key)
        .font(k.ty.text_xsmall)
        .color(k.c.text_muted)
        .wrap()
        .w_full()
}

/// Where the Private Base sign-in card is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigninPlacement {
    /// Settings › Account (handles, contacts).
    Account,
    /// Settings › Sync & Devices when the hosted Virtual Device needs a signed-in account.
    /// Rendered in a different settings section than [`Self::Account`], never together, so the
    /// shared control keys stay unique.
    VirtualDevice,
}

/// Code-entry step of email sign-in, shared by Settings (`prefix` `settings/account`) and
/// onboarding (`onboarding/handle`): the email the code went to, the code field (marked as a
/// one-time code so iOS / Android AutoFill offer it from Mail or Messages), **Paste code**
/// (reads the clipboard only when pressed), **Verify code**, **Send a new code**, and **Use a
/// different email** (focuses `email_input_key`).
pub(crate) fn email_code_step(
    c: &ContactsViewState,
    prefix: &'static str,
    email_input_key: &'static str,
    control_h: Option<f32>,
    k: &Kit,
) -> [El; 3] {
    let target_hint = match c.email_edit.text.trim() {
        "" => "your email",
        other => other,
    };
    let code_blocked = c.busy || c.email_code_expired;
    let mut code_input = TextInput::new(&c.email_code_edit)
        .placeholder("6-digit code")
        .label(strings::ACCOUNT_CODE_LABEL)
        .input_mode(rune::InputMode::Numeric)
        .autofill(rune::Autofill::OneTimeCode)
        .max_len(EMAIL_CODE_LEN)
        .width(None)
        .disabled(code_blocked)
        .on_edit_opt(|s: &mut AppState| sign_in_contacts_mut(s).map(|c| &mut c.email_code_edit))
        .on_submit(|s: &mut AppState, tx: &mut Tx| verify_typed_email_code(s, tx));
    if let Some(h) = control_h {
        code_input = code_input.height(h);
    }
    let code_input = code_input
        .build(k)
        .key(format!("{prefix}/code-input"))
        .w_full();

    let verify_btn = scroll_safe_disabled(
        Button::new(strings::ACCOUNT_VERIFY_CODE)
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Regular)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| verify_typed_email_code(s, tx)),
        code_blocked,
        ButtonVariant::Contrast,
        k,
    )
    .build(k)
    .key(format!("{prefix}/verify-btn"));
    let paste_btn = scroll_safe_disabled(
        Button::new(strings::ACCOUNT_PASTE_CODE)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .icon(&icons::raw::CLIPBOARD)
            .press_on_return(true)
            .on_press(|_s: &mut AppState, tx: &mut Tx| {
                tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                    paste_email_code(s, content.text(), tx);
                });
            }),
        code_blocked,
        ButtonVariant::Outline,
        k,
    )
    .build(k)
    .key(format!("{prefix}/paste-code-btn"));
    let resend_variant = if c.email_code_expired {
        ButtonVariant::Contrast
    } else {
        ButtonVariant::Ghost
    };
    let resend_btn = scroll_safe_disabled(
        Button::new(strings::ACCOUNT_SEND_NEW_CODE)
            .variant(resend_variant)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::REFRESH_CW)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| resend_email_code(s, tx)),
        c.busy,
        resend_variant,
        k,
    )
    .build(k)
    .key(format!("{prefix}/resend-code-btn"));
    let change_email_btn = scroll_safe_disabled(
        Button::new(strings::ACCOUNT_USE_DIFFERENT_EMAIL)
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::PENCIL)
            .press_on_return(true)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                cancel_email_sign_in(s, email_input_key, tx);
            }),
        c.busy,
        ButtonVariant::Ghost,
        k,
    )
    .build(k)
    .key(format!("{prefix}/change-email-btn"));

    [
        text(strings::ACCOUNT_CODE_SENT.replace("{name}", target_hint))
            .key(format!("{prefix}/code-sent-hint"))
            .font(k.ty.small)
            .color(k.c.text_strong)
            .wrap()
            .w_full(),
        Field::new()
            .label(strings::ACCOUNT_CODE_LABEL)
            .control(code_input)
            .build(k)
            .key(format!("{prefix}/code-field")),
        row()
            .key(format!("{prefix}/verify-actions"))
            .w_full()
            .flex_wrap()
            .gap(8.0)
            .items_center()
            .child(verify_btn)
            .child(paste_btn)
            .child(resend_btn)
            .child(change_email_btn),
    ]
}

/// Private Base sign-in card (email code, plus passkey where the platform has an authenticator).
pub(crate) fn signin_card(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    label_w: f32,
    placement: SigninPlacement,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let c = &unlocked.contacts;
    let (card_key, title, body) = match placement {
        SigninPlacement::Account => (
            "settings/account/signin-card",
            strings::ACCOUNT_TITLE,
            strings::ACCOUNT_BODY,
        ),
        SigninPlacement::VirtualDevice => (
            "sync-diag/vd-signin-card",
            strings::VD_SIGNIN_TITLE,
            strings::VD_SIGNIN_BODY,
        ),
    };
    let mut card = field_card(card_key).title(title).gap(10.0);

    if c.account.signed_in {
        let pill = status_pill(
            "settings/account/signed-in-pill",
            strings::ACCOUNT_SIGNED_IN,
            Some(&icons::raw::CIRCLE_CHECK),
            PillTone::Success,
            k,
            ext,
        );
        let signout_btn = scroll_safe_disabled(
            Button::new(strings::ACCOUNT_SIGN_OUT)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::LOG_OUT)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    dispatch_contacts_command(s, ContactsCommand::SignOut, tx);
                }),
            c.busy,
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("settings/account/signout-btn");

        let identity = c
            .account
            .email
            .as_deref()
            .unwrap_or(strings::ACCOUNT_IDENTITY_PASSKEY);
        card = card
            .child(
                field_row("settings/account/status-row", "Status", pill)
                    .label_width(label_w)
                    .stacked(compact)
                    .trailing(signout_btn)
                    .build(k),
            )
            .child(
                field_row(
                    "settings/account/identity-row",
                    strings::ACCOUNT_IDENTITY_LABEL,
                    text(identity)
                        .key("settings/account/identity-text")
                        .font(k.ty.ui)
                        .color(k.c.text_strong)
                        .selectable(true)
                        .truncate()
                        .w_full(),
                )
                .label_width(label_w)
                .stacked(compact)
                .build(k),
            )
            .child(
                text(body)
                    .key("settings/account/body")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    } else {
        let show_passkey = c.account.methods.passkey && c.account.passkey_authenticator;
        let show_email = c.account.methods.email_code || !show_passkey;
        // A passkey-only account has no verified contact, which the hosted Virtual Device
        // requires by default: offer only signing in to an existing account there.
        let offer_passkey_sign_up = placement == SigninPlacement::Account;

        // Sign-in is per device and never syncs: a handle synced from another device does not
        // sign this one in.
        if c.my_handle.is_some() {
            card = card.child(
                Callout::info()
                    .description(strings::ACCOUNT_DEVICE_NEEDS_SIGN_IN)
                    .icon(&icons::raw::INFO)
                    .build(k)
                    .key("settings/account/device-needs-sign-in")
                    .w_full(),
            );
        }

        card = card
            .child(
                text(body)
                    .key("settings/account/body")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            // Before any email or passkey entry: the Virtual Device is free for now, paid later.
            .child(virtual_device_pricing_notice(
                "settings/account/vd-pricing-notice",
                k,
            ));

        if show_passkey {
            let passkey_row = row()
                .key("settings/account/passkey-actions")
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .items_center()
                .child(
                    scroll_safe_disabled(
                        Button::new(strings::ACCOUNT_SIGN_IN_PASSKEY)
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .icon(&icons::raw::KEY_ROUND)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(s, ContactsCommand::SignInPasskey, tx);
                            }),
                        c.busy,
                        ButtonVariant::Contrast,
                        k,
                    )
                    .build(k)
                    .key("settings/account/passkey-btn"),
                )
                .children(offer_passkey_sign_up.then(|| {
                    scroll_safe_disabled(
                        Button::new(strings::ACCOUNT_CREATE_PASSKEY)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(s, ContactsCommand::SignUpPasskey, tx);
                            }),
                        c.busy,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/account/create-passkey-btn")
                }));

            card = card.child(passkey_row);
            if offer_passkey_sign_up {
                card = card.child(
                    text(strings::ACCOUNT_PASSKEY_NOTE)
                        .key("settings/account/passkey-note")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            }
        }

        if show_email {
            if show_passkey {
                card = card.child(hairline("settings/account/signin-div", k));
            }
            let email_variant = if show_passkey {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Contrast
            };
            if c.email_code.is_some() {
                card = card.children(email_code_step(
                    c,
                    "settings/account",
                    "settings/account/email-input",
                    None,
                    k,
                ));
            } else {
                let email_input = TextInput::new(&c.email_edit)
                    .placeholder("you@example.com")
                    .label(strings::ACCOUNT_EMAIL_LABEL)
                    .input_mode(rune::InputMode::Email)
                    .autofill(rune::Autofill::Email)
                    .width(None)
                    .disabled(c.busy)
                    .on_edit_opt(|s: &mut AppState| {
                        s.unlocked_mut().map(|u| &mut u.contacts.email_edit)
                    })
                    .build(k)
                    .key("settings/account/email-input")
                    .w_full();
                let email_btn = scroll_safe_disabled(
                    Button::new(strings::ACCOUNT_SIGN_IN_EMAIL)
                        .variant(email_variant)
                        .control_size(ControlSize::Regular)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let email = s
                                .unlocked()
                                .map(|u| u.contacts.email_edit.text.trim().to_owned())
                                .unwrap_or_default();
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::StartEmailSignIn { email },
                                tx,
                            );
                        }),
                    c.busy,
                    email_variant,
                    k,
                )
                .build(k)
                .key("settings/account/email-btn");

                card = card
                    .child(
                        Field::new()
                            .label(strings::ACCOUNT_EMAIL_LABEL)
                            .control(email_input)
                            .build(k)
                            .key("settings/account/email-field"),
                    )
                    .child(
                        row()
                            .key("settings/account/email-actions")
                            .w_full()
                            .flex_wrap()
                            .gap(8.0)
                            .child(email_btn),
                    );
            }
        }
    }

    if let Some(err) = &c.error_message {
        card = card.child(
            Callout::danger()
                .title("Account error")
                .description(err.clone())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("settings/account/signin-error")
                .w_full(),
        );
    }

    card.build(k, ext)
}

fn build_handle_card(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    label_w: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let c = &unlocked.contacts;
    let form = &c.handle_form;
    let mut card = field_card("settings/account/handle-card")
        .title(strings::HANDLE_TITLE)
        .gap(10.0);

    if let Some(mine) = &c.my_handle {
        let shown = display_handle(&mine.handle);
        let agent_addr = display_agent_address(&mine.handle);
        let state_pill = if mine.published {
            status_pill(
                "settings/account/handle-state-pill",
                strings::HANDLE_ACTIVE,
                Some(&icons::raw::CIRCLE_CHECK),
                PillTone::Success,
                k,
                ext,
            )
        } else {
            status_pill(
                "settings/account/handle-state-pill",
                strings::HANDLE_PUBLISHING,
                Some(&icons::raw::CLOCK),
                PillTone::Accent,
                k,
                ext,
            )
        };
        let release_btn = scroll_safe_disabled(
            Button::new(strings::HANDLE_RELEASE)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.handle_form.confirm_release_open = true;
                    }
                }),
            !c.account.signed_in || form.claiming,
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("settings/account/release-btn");

        card = card
            .child(
                field_row(
                    "settings/account/current-handle-row",
                    "Handle",
                    row()
                        .key("settings/account/current-handle-val")
                        .w_full()
                        .flex_wrap()
                        .gap(8.0)
                        .items_center()
                        .child(
                            text(shown)
                                .key("settings/account/current-handle-text")
                                .font(ext.secret_mono)
                                .color(k.c.text_strong)
                                .selectable(true)
                                .truncate(),
                        )
                        .child(state_pill),
                )
                .label_width(label_w)
                .stacked(compact)
                .trailing(release_btn)
                .build(k),
            )
            .child(
                field_row(
                    "settings/account/agent-addr-row",
                    "Agent address",
                    text(agent_addr)
                        .key("settings/account/agent-addr-text")
                        .font(ext.secret_mono)
                        .color(k.c.text_muted)
                        .selectable(true)
                        .truncate()
                        .w_full(),
                )
                .label_width(label_w)
                .stacked(compact)
                .build(k),
            );
    }

    if c.account.signed_in {
        if c.my_handle.is_some() {
            card = card.child(hairline("settings/account/handle-div", k));
        }

        let input_busy = form.checking || form.claiming;
        let trimmed = form.input_edit.text.trim();
        let preview_handle = handle_preview_label(trimmed);
        let is_change = c.my_handle.is_some();
        let claim_label = if is_change {
            preview_handle.as_deref().map_or_else(
                || "Change handle".to_owned(),
                |h| strings::HANDLE_CHANGE.replace("{handle}", h),
            )
        } else {
            preview_handle.as_deref().map_or_else(
                || "Claim handle".to_owned(),
                |h| strings::HANDLE_CLAIM.replace("{handle}", h),
            )
        };

        let handle_input = TextInput::new(&form.input_edit)
            .placeholder(strings::HANDLE_FIELD_PLACEHOLDER)
            .label(strings::HANDLE_TITLE)
            .width(None)
            .disabled(input_busy)
            .on_edit_opt(|s: &mut AppState| {
                s.unlocked_mut()
                    .map(|u| &mut u.contacts.handle_form.input_edit)
            })
            .build(k)
            .key("settings/account/handle-input")
            .w_full();

        let check_btn = scroll_safe_disabled(
            Button::new(strings::HANDLE_CHECK)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    let input = s
                        .unlocked()
                        .map(|u| u.contacts.handle_form.input_edit.text.clone())
                        .unwrap_or_default();
                    dispatch_contacts_command(s, ContactsCommand::CheckHandle { input }, tx);
                }),
            input_busy || trimmed.is_empty(),
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("settings/account/check-btn");

        let claim_btn = scroll_safe_disabled(
            Button::new(claim_label)
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let input = s
                        .unlocked()
                        .map(|u| u.contacts.handle_form.input_edit.text.clone())
                        .unwrap_or_default();
                    if let Err(err) = check_claimable_by_human(&input) {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.handle_form.error_message = Some(err.message().to_owned());
                        }
                        return;
                    }
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.handle_form.error_message = None;
                        if is_change {
                            u.contacts.handle_form.confirm_change_open = true;
                            return;
                        }
                    }
                    dispatch_contacts_command(s, ContactsCommand::ClaimHandle { input }, tx);
                }),
            input_busy || trimmed.is_empty(),
            ButtonVariant::Contrast,
            k,
        )
        .build(k)
        .key("settings/account/claim-btn");

        card = card
            .child(
                Field::new()
                    .label(if is_change { "New handle" } else { "Handle" })
                    .control(handle_input)
                    .build(k)
                    .key("settings/account/handle-field"),
            )
            .child(
                row()
                    .key("settings/account/handle-actions")
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .items_center()
                    .child(check_btn)
                    .child(claim_btn),
            );

        if let Some((norm, result)) = &form.checked {
            card = card.child(render_check_result(
                "settings/account/handle-check-result",
                norm,
                result,
                k,
                ext,
            ));
        }

        if let Some(err) = &form.error_message {
            card = card.child(
                Callout::danger()
                    .title("Handle error")
                    .description(err.clone())
                    .icon(&icons::raw::TRIANGLE_ALERT)
                    .role("alert")
                    .build(k)
                    .key("settings/account/handle-error")
                    .w_full(),
            );
        }
    } else if c.my_handle.is_none() {
        card = card.child(
            text("Sign in above to claim a handle.")
                .key("settings/account/handle-signed-out-hint")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    card.build(k, ext)
}

fn build_link_card(unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let c = &unlocked.contacts;
    let border = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };
    let mut card = field_card("settings/account/link-card")
        .title(strings::LINK_TITLE)
        .gap(10.0)
        .child(
            text(strings::LINK_BODY)
                .key("settings/account/link-body")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if let Some(link) = &c.contact_link {
        let fallback_qr = c
            .link_matrix
            .is_none()
            .then(|| QrMatrix::encode_secret(&link.url, ErrorCorrection::Medium).ok())
            .flatten();
        if let Some(matrix) = c.link_matrix.as_ref().or(fallback_qr.as_ref()) {
            let qr_size = if compact { 180.0 } else { 196.0 };
            card = card.child(
                col()
                    .key("settings/account/link-qr-wrap")
                    .w_full()
                    .items_center()
                    .child(qr_canvas_with_prefix(
                        "settings-account-link-qr",
                        matrix,
                        qr_size,
                        "Contact link QR code",
                        k,
                    )),
            );
        }

        let url_well = row()
            .key("settings/account/link-url-well")
            .w_full()
            .px(10.0)
            .py(8.0)
            .items_center()
            .radius(8.0)
            .fill(ext.surface_well)
            .border(1.0, border)
            .child(
                text(link.url.expose_secret())
                    .key("settings/account/link-url")
                    .font(ext.secret_mono)
                    .color(k.c.text_accent)
                    .selectable(true)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            );

        card = card.child(url_well).child(
            row()
                .key("settings/account/link-actions")
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .items_center()
                .child(
                    Button::new(strings::LINK_COPY)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::COPY)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let url = s
                                .unlocked()
                                .and_then(|u| u.contacts.contact_link.as_ref())
                                .map(|l| l.url.expose_secret().to_owned());
                            if let Some(u) = url {
                                s.copy_secret_value("Contact link", &u, tx);
                            }
                        })
                        .build(k)
                        .key("settings/account/link-copy-btn"),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new(strings::LINK_RESET)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::REFRESH_CW)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(s, ContactsCommand::ResetContactLink, tx);
                            }),
                        c.busy || !c.account.signed_in,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/account/link-reset-btn"),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new(strings::LINK_DELETE)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::TRASH)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(
                                    s,
                                    ContactsCommand::DeleteContactLink,
                                    tx,
                                );
                            }),
                        c.busy || !c.account.signed_in,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/account/link-delete-btn"),
                ),
        );
    } else {
        card = card.child(
            row()
                .key("settings/account/link-create-row")
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(
                    scroll_safe_disabled(
                        Button::new(strings::LINK_CREATE)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .icon(&icons::raw::LINK)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(s, ContactsCommand::LoadContactLink, tx);
                            }),
                        c.busy || !c.account.signed_in,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/account/link-create-btn"),
                ),
        );
    }

    card.build(k, ext)
}

fn build_directory_card(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    label_w: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let c = &unlocked.contacts;
    let dir = &c.directory;
    let mut card = field_card("settings/account/directory-card")
        .title(strings::DIRECTORY_TITLE)
        .gap(10.0);

    if let Some(alarm) = dir.alarm {
        let alarm_text = match alarm {
            HandlesAlarm::BindingUnexpected => strings::DIRECTORY_ALARM_UNEXPECTED,
            HandlesAlarm::DirectoryInconsistent => strings::DIRECTORY_ALARM_INCONSISTENT,
            HandlesAlarm::Moderated => strings::DIRECTORY_ALARM_MODERATED,
            HandlesAlarm::Suspended => strings::DIRECTORY_ALARM_SUSPENDED,
        };
        card = card
            .child(
                Callout::danger()
                    .title("Directory alert")
                    .description(alarm_text)
                    .icon(&icons::raw::SHIELD_ALERT)
                    .role("alert")
                    .build(k)
                    .key("settings/account/directory-alarm")
                    .w_full(),
            )
            .child(
                row()
                    .key("settings/account/directory-alarm-actions")
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .child(
                        Button::new(strings::DIRECTORY_CLEAR_ALARM)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(
                                    s,
                                    ContactsCommand::ClearDirectoryAlarm,
                                    tx,
                                );
                            })
                            .build(k)
                            .key("settings/account/clear-alarm-btn"),
                    ),
            );
    } else {
        let status_el = if c.my_handle.is_none() || !c.account.signed_in {
            let hint = if c.my_handle.is_none() {
                strings::DIRECTORY_NEEDS_HANDLE
            } else {
                strings::DIRECTORY_NEEDS_SIGN_IN
            };
            text(hint)
                .key("settings/account/directory-hint")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
        } else {
            let (pill_label, pill_icon, pill_tone) = if c.directory_checking {
                (
                    strings::DIRECTORY_CHECKING,
                    &icons::raw::REFRESH_CW,
                    PillTone::Accent,
                )
            } else if dir.last_check_unix_secs.is_some() {
                (
                    strings::DIRECTORY_VERIFIED,
                    &icons::raw::SHIELD_CHECK,
                    PillTone::Success,
                )
            } else {
                (
                    strings::DIRECTORY_NOT_CHECKED,
                    &icons::raw::SHIELD,
                    PillTone::Muted,
                )
            };
            status_pill(
                "settings/account/directory-pill",
                pill_label,
                Some(pill_icon),
                pill_tone,
                k,
                ext,
            )
        };
        card = card.child(
            field_row(
                "settings/account/directory-status-row",
                strings::DIRECTORY_LABEL,
                status_el,
            )
            .label_width(label_w)
            .stacked(compact)
            .build(k),
        );
    }

    card = card
        .child(
            field_row(
                "settings/account/directory-lookups-row",
                strings::DIRECTORY_LOOKUPS_LABEL,
                text(lookups_label(dir))
                    .key("settings/account/directory-lookups-text")
                    .font(ext.ui_tabular)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .label_width(label_w)
            .stacked(compact)
            .build(k),
        )
        .child(
            row()
                .key("settings/account/directory-actions")
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(
                    scroll_safe_disabled(
                        Button::new(strings::DIRECTORY_CHECK_NOW)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::REFRESH_CW)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(
                                    s,
                                    ContactsCommand::CheckDirectoryNow,
                                    tx,
                                );
                            }),
                        c.busy
                            || c.directory_checking
                            || c.my_handle.is_none()
                            || !c.account.signed_in,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/account/directory-check-btn"),
                ),
        )
        .child(hairline("settings/account/identity-div", k))
        .child(
            row()
                .key("settings/account/identity-actions")
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(
                    scroll_safe_disabled(
                        Button::new(strings::IDENTITY_RESET)
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::SHIELD_ALERT)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState| {
                                if let Some(u) = s.unlocked_mut() {
                                    u.contacts.confirm_identity_reset_open = true;
                                }
                            }),
                        c.busy,
                        ButtonVariant::Danger,
                        k,
                    )
                    .build(k)
                    .key("settings/account/identity-reset-btn"),
                ),
        );

    card.build(k, ext)
}

fn mount_account_dialogs(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let dialog_w = if compact { 350.0 } else { 420.0 };
    let c = &unlocked.contacts;

    if c.handle_form.confirm_change_open {
        let target = handle_preview_label(c.handle_form.input_edit.text.trim())
            .unwrap_or_else(|| "@handle".to_owned());
        mount_confirm_dialog(
            "settings/account/change-dialog",
            "Change handle?",
            strings::HANDLE_CHANGE_CONFIRM.replace("{handle}", &target),
            strings::HANDLE_CHANGE.replace("{handle}", &target),
            ButtonVariant::Contrast,
            dialog_w,
            k,
            layer,
            |s| {
                if let Some(u) = s.unlocked_mut() {
                    u.contacts.handle_form.confirm_change_open = false;
                }
            },
            |s, tx| {
                let input = s
                    .unlocked_mut()
                    .map(|u| {
                        u.contacts.handle_form.confirm_change_open = false;
                        u.contacts.handle_form.input_edit.text.clone()
                    })
                    .unwrap_or_default();
                dispatch_contacts_command(s, ContactsCommand::ChangeHandle { input }, tx);
            },
        );
    }

    if c.handle_form.confirm_release_open {
        let current = c
            .my_handle
            .as_ref()
            .map_or_else(|| "your handle".to_owned(), |m| display_handle(&m.handle));
        mount_confirm_dialog(
            "settings/account/release-dialog",
            "Release handle?",
            strings::HANDLE_RELEASE_CONFIRM.replace("{handle}", &current),
            strings::HANDLE_RELEASE.to_owned(),
            ButtonVariant::Danger,
            dialog_w,
            k,
            layer,
            |s| {
                if let Some(u) = s.unlocked_mut() {
                    u.contacts.handle_form.confirm_release_open = false;
                }
            },
            |s, tx| {
                if let Some(u) = s.unlocked_mut() {
                    u.contacts.handle_form.confirm_release_open = false;
                }
                dispatch_contacts_command(s, ContactsCommand::ReleaseHandle, tx);
            },
        );
    }

    if c.confirm_identity_reset_open {
        mount_confirm_dialog(
            "settings/account/identity-reset-dialog",
            "Reset security code?",
            strings::IDENTITY_RESET_CONFIRM.to_owned(),
            strings::IDENTITY_RESET.to_owned(),
            ButtonVariant::Danger,
            dialog_w,
            k,
            layer,
            |s| {
                if let Some(u) = s.unlocked_mut() {
                    u.contacts.confirm_identity_reset_open = false;
                }
            },
            |s, tx| {
                if let Some(u) = s.unlocked_mut() {
                    u.contacts.confirm_identity_reset_open = false;
                }
                dispatch_contacts_command(s, ContactsCommand::ResetContactIdentity, tx);
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn mount_confirm_dialog(
    key: &'static str,
    title: &'static str,
    description: String,
    confirm_label: String,
    confirm_variant: ButtonVariant,
    width: f32,
    k: &Kit,
    layer: &mut Vec<El>,
    on_cancel: fn(&mut AppState),
    on_confirm: fn(&mut AppState, &mut Tx),
) {
    let footer = row()
        .key(format!("{key}/footer"))
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(on_cancel)
                .build(k)
                .key(format!("{key}/cancel-btn")),
        )
        .child(
            Button::new(confirm_label)
                .variant(confirm_variant)
                .press_on_return(true)
                .on_press(on_confirm)
                .build(k)
                .key(format!("{key}/confirm-btn")),
        );

    Dialog::new(key, title)
        .content_key(key)
        .description(description)
        .open(true)
        .width(width)
        .fit()
        .body_padded(true)
        .footer(footer)
        .on_close(on_cancel)
        .build(k, layer);
}

pub(crate) fn render_check_result(
    key: &str,
    norm: &str,
    result: &HandleCheckView,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let shown = display_handle(norm);
    match result {
        HandleCheckView::Available => status_pill(
            key,
            strings::HANDLE_AVAILABLE.replace("{handle}", &shown),
            Some(&icons::raw::CIRCLE_CHECK),
            PillTone::Success,
            k,
            ext,
        ),
        HandleCheckView::Taken => status_pill(
            key,
            strings::HANDLE_TAKEN.replace("{handle}", &shown),
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Warning,
            k,
            ext,
        ),
        HandleCheckView::Unavailable => status_pill(
            key,
            strings::HANDLE_UNAVAILABLE.replace("{handle}", &shown),
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Warning,
            k,
            ext,
        ),
        HandleCheckView::Invalid { message } => text(message.as_str())
            .key(key)
            .font(k.ty.small_medium)
            .color(k.c.danger.fg)
            .wrap()
            .w_full(),
    }
}

/// What the lookups row says: this device's cached blind lookup tokens, never a server quota.
/// Before the first directory check nothing is known, and `0` means "fetched when needed".
fn lookups_label(dir: &HandleDirectoryStatus) -> String {
    if dir.last_check_unix_secs.is_none() {
        strings::DIRECTORY_LOOKUPS_NOT_LOADED.to_owned()
    } else if dir.lookups_left == 0 {
        strings::DIRECTORY_LOOKUPS_ON_DEMAND.to_owned()
    } else {
        strings::DIRECTORY_LOOKUPS_READY.replace("{count}", &dir.lookups_left.to_string())
    }
}

pub(crate) fn handle_preview_label(trimmed: &str) -> Option<String> {
    let bare = trimmed.strip_prefix('@').unwrap_or(trimmed).trim();
    if bare.is_empty() {
        None
    } else {
        Some(display_handle(&bare.to_ascii_lowercase()))
    }
}

#[inline]
fn hairline(key: &str, k: &Kit) -> El {
    let color = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };
    el().key(key).w_full().h(1.0).fill(color).a11y_hidden()
}
