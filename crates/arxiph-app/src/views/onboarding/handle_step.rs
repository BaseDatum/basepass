// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional onboarding step: "Choose a handle" (`OnboardingStep::Handle`).
//!
//! Shown after Biometrics (or Recovery Kit when Biometrics is skipped) on newly created vaults.
//! Skipping never produces an error; failures render inline while keeping "Skip for now" enabled.

use arxiph_core::handles::{check_claimable_by_human, display_agent_address, display_handle};
use arxiph_crypto::secret::secret_string;
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Field, TextInput};

use crate::contacts_dispatch::dispatch_contacts_command;
use crate::contacts_state::ContactsCommand;
use crate::contacts_strings as strings;
use crate::onboarding_state::OnboardingState;
use crate::state::AppState;
use crate::views::account_settings::{handle_preview_label, render_check_result};
use crate::views::components::{PillTone, field_card, scroll_safe_disabled, status_pill};

use super::{STEP_TITLE_STYLE, control_height};

/// Render the optional "Choose a handle" onboarding step.
#[must_use]
pub(crate) fn handle_step(
    state: &AppState,
    ob: &OnboardingState,
    k: &Kit,
    ext: &ArxiphExt,
    compact: bool,
) -> El {
    let _ = state;
    let cta_h = control_height(k, compact);
    let contacts = ob.pending_vault.as_deref().map(|v| &v.contacts);
    let account = contacts.map(|c| &c.account);
    let signed_in = account.is_some_and(|a| a.signed_in);
    let my_handle = contacts.and_then(|c| c.my_handle.as_ref());
    let form = &ob.handle;
    let busy = contacts.is_some_and(|c| c.busy);

    let mut card = field_card("onboarding/handle/card").gap(10.0);

    if let Some(mine) = my_handle {
        let shown = display_handle(&mine.handle);
        let agent = display_agent_address(&mine.handle);
        let pill = if mine.published {
            status_pill(
                "onboarding/handle/claimed-pill",
                "Claimed",
                Some(&icons::raw::CIRCLE_CHECK),
                PillTone::Success,
                k,
                ext,
            )
        } else {
            status_pill(
                "onboarding/handle/claimed-pill",
                strings::HANDLE_PUBLISHING,
                Some(&icons::raw::CLOCK),
                PillTone::Accent,
                k,
                ext,
            )
        };
        card = card
            .child(
                row()
                    .key("onboarding/handle/claimed-row")
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .items_center()
                    .child(
                        text(shown)
                            .key("onboarding/handle/claimed-handle")
                            .font(ext.secret_mono)
                            .color(k.c.text_strong)
                            .selectable(true)
                            .nowrap(),
                    )
                    .child(pill),
            )
            .child(
                text(strings::AGENT_ADDRESS_BODY.replace("{agent}", &agent))
                    .key("onboarding/handle/agent-hint")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    } else if !signed_in {
        let show_passkey = account.map_or(ob.passkey_available, |a| {
            a.methods.passkey && a.passkey_authenticator
        });
        let show_email =
            contacts.is_some() && account.is_none_or(|a| a.methods.email_code || !show_passkey);

        card = card.child(
            text(strings::ACCOUNT_BODY)
                .key("onboarding/handle/signin-body")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

        if show_passkey {
            card = card
                .child(
                    row()
                        .key("onboarding/handle/passkey-actions")
                        .w_full()
                        .flex_wrap()
                        .gap(8.0)
                        .child(
                            scroll_safe_disabled(
                                Button::new(strings::ACCOUNT_SIGN_IN_PASSKEY)
                                    .variant(ButtonVariant::Contrast)
                                    .control_size(ControlSize::Regular)
                                    .icon(&icons::raw::KEY_ROUND)
                                    .press_on_return(true)
                                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                                        dispatch_contacts_command(
                                            s,
                                            ContactsCommand::SignInPasskey,
                                            tx,
                                        );
                                    }),
                                busy,
                                ButtonVariant::Contrast,
                                k,
                            )
                            .build(k)
                            .key("onboarding/handle/passkey-btn"),
                        )
                        .child(
                            scroll_safe_disabled(
                                Button::new(strings::ACCOUNT_CREATE_PASSKEY)
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Regular)
                                    .press_on_return(true)
                                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                                        dispatch_contacts_command(
                                            s,
                                            ContactsCommand::SignUpPasskey,
                                            tx,
                                        );
                                    }),
                                busy,
                                ButtonVariant::Outline,
                                k,
                            )
                            .build(k)
                            .key("onboarding/handle/create-passkey-btn"),
                        ),
                )
                .child(
                    text(strings::ACCOUNT_PASSKEY_NOTE)
                        .key("onboarding/handle/passkey-note")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
        }

        if show_email && let Some(c) = contacts {
            let email_variant = if show_passkey {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Contrast
            };
            let email_input = TextInput::new(&c.email_edit)
                .height(cta_h)
                .placeholder("you@example.com")
                .label(strings::ACCOUNT_EMAIL_LABEL)
                .width(None)
                .disabled(busy)
                .on_edit_opt(|s: &mut AppState| {
                    s.onboarding_mut()
                        .and_then(|o| o.pending_vault.as_deref_mut())
                        .map(|v| &mut v.contacts.email_edit)
                })
                .build(k)
                .key("onboarding/handle/email-input")
                .w_full();

            let email_btn = scroll_safe_disabled(
                Button::new(strings::ACCOUNT_SIGN_IN_EMAIL)
                    .variant(email_variant)
                    .control_size(ControlSize::Regular)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        let email = s
                            .onboarding()
                            .and_then(|o| o.pending_vault.as_deref())
                            .map(|v| v.contacts.email_edit.text.trim().to_owned())
                            .unwrap_or_default();
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::StartEmailSignIn { email },
                            tx,
                        );
                    }),
                busy,
                email_variant,
                k,
            )
            .build(k)
            .key("onboarding/handle/email-btn");

            card = card
                .child(
                    Field::new()
                        .label(strings::ACCOUNT_EMAIL_LABEL)
                        .control(email_input)
                        .build(k)
                        .key("onboarding/handle/email-field"),
                )
                .child(
                    row()
                        .key("onboarding/handle/email-actions")
                        .w_full()
                        .flex_wrap()
                        .gap(8.0)
                        .child(email_btn),
                );

            if c.email_code.is_some() {
                let code_input = TextInput::new(&c.email_code_edit)
                    .secure()
                    .height(cta_h)
                    .placeholder("6-digit code")
                    .label(strings::ACCOUNT_CODE_LABEL)
                    .width(None)
                    .disabled(busy)
                    .on_edit_opt(|s: &mut AppState| {
                        s.onboarding_mut()
                            .and_then(|o| o.pending_vault.as_deref_mut())
                            .map(|v| &mut v.contacts.email_code_edit)
                    })
                    .build(k)
                    .key("onboarding/handle/code-input")
                    .w_full();
                let verify_btn = scroll_safe_disabled(
                    Button::new("Verify code")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let code = s
                                .onboarding()
                                .and_then(|o| o.pending_vault.as_deref())
                                .map(|v| secret_string(v.contacts.email_code_edit.text.clone()))
                                .unwrap_or_else(|| secret_string(String::new()));
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::VerifyEmailCode { code },
                                tx,
                            );
                        }),
                    busy,
                    ButtonVariant::Contrast,
                    k,
                )
                .build(k)
                .key("onboarding/handle/verify-btn");

                card = card
                    .child(
                        Field::new()
                            .label(strings::ACCOUNT_CODE_LABEL)
                            .control(code_input)
                            .build(k)
                            .key("onboarding/handle/code-field"),
                    )
                    .child(
                        row()
                            .key("onboarding/handle/verify-actions")
                            .w_full()
                            .flex_wrap()
                            .gap(8.0)
                            .child(verify_btn),
                    );
            }
        }
    } else {
        let input_busy = form.checking || form.claiming;
        let trimmed = form.input_edit.text.trim();
        let preview = handle_preview_label(trimmed);
        let claim_label = preview.as_deref().map_or_else(
            || "Claim handle".to_owned(),
            |h| strings::HANDLE_CLAIM.replace("{handle}", h),
        );

        let handle_input = TextInput::new(&form.input_edit)
            .height(cta_h)
            .placeholder(strings::HANDLE_FIELD_PLACEHOLDER)
            .label(strings::HANDLE_TITLE)
            .width(None)
            .disabled(input_busy)
            .on_edit_opt(|s: &mut AppState| s.onboarding_mut().map(|o| &mut o.handle.input_edit))
            .build(k)
            .key("onboarding/handle/input")
            .w_full();

        let check_btn = scroll_safe_disabled(
            Button::new(strings::HANDLE_CHECK)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    let input = s
                        .onboarding()
                        .map(|o| o.handle.input_edit.text.clone())
                        .unwrap_or_default();
                    dispatch_contacts_command(s, ContactsCommand::CheckHandle { input }, tx);
                }),
            input_busy || trimmed.is_empty(),
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("onboarding/handle/check-btn");

        let claim_btn = scroll_safe_disabled(
            Button::new(claim_label)
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    let input = s
                        .onboarding()
                        .map(|o| o.handle.input_edit.text.clone())
                        .unwrap_or_default();
                    if let Err(err) = check_claimable_by_human(&input) {
                        if let Some(o) = s.onboarding_mut() {
                            o.handle.error_message = Some(err.message().to_owned());
                        }
                        return;
                    }
                    if let Some(o) = s.onboarding_mut() {
                        o.handle.error_message = None;
                    }
                    dispatch_contacts_command(s, ContactsCommand::ClaimHandle { input }, tx);
                }),
            input_busy || trimmed.is_empty(),
            ButtonVariant::Contrast,
            k,
        )
        .build(k)
        .key("onboarding/handle/claim-btn");

        card = card
            .child(
                row()
                    .key("onboarding/handle/signed-in-row")
                    .w_full()
                    .items_center()
                    .child(status_pill(
                        "onboarding/handle/signed-in-pill",
                        strings::ACCOUNT_SIGNED_IN,
                        Some(&icons::raw::CIRCLE_CHECK),
                        PillTone::Success,
                        k,
                        ext,
                    )),
            )
            .child(
                Field::new()
                    .label(strings::HANDLE_TITLE)
                    .control(handle_input)
                    .build(k)
                    .key("onboarding/handle/input-field"),
            )
            .child(
                row()
                    .key("onboarding/handle/claim-actions")
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .items_center()
                    .child(check_btn)
                    .child(claim_btn),
            );

        if let Some((norm, result)) = &form.checked {
            card = card.child(render_check_result(
                "onboarding/handle/check-status",
                norm,
                result,
                k,
                ext,
            ));
        }
    }

    if let Some(err) = form
        .error_message
        .as_ref()
        .or_else(|| contacts.and_then(|c| c.error_message.as_ref()))
    {
        card = card.child(
            Callout::danger()
                .title("Couldn't complete that step")
                .description(err.clone())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("onboarding/handle/error")
                .w_full(),
        );
    }

    let claimed = my_handle.is_some();
    let mut skip_or_continue = Button::new(if claimed {
        strings::ONBOARDING_CONTINUE
    } else {
        strings::ONBOARDING_SKIP
    })
    .variant(if claimed {
        ButtonVariant::Contrast
    } else {
        ButtonVariant::Outline
    })
    .control_size(ControlSize::Large)
    .press_on_return(true)
    .on_press(|s: &mut AppState, tx: &mut Tx| {
        s.advance_from_onboarding_handle(tx);
    })
    .build(k)
    .key("onboarding/handle/skip-btn")
    .w_full()
    .h(cta_h)
    .radius(k.radius.md);

    if claimed {
        skip_or_continue = skip_or_continue.default_button();
    }

    col()
        .key("onboarding/handle/root")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .key("onboarding/handle/header")
                .w_full()
                .gap(4.0)
                .child(
                    text(strings::ONBOARDING_HANDLE_TITLE)
                        .key("onboarding/handle/title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(strings::ONBOARDING_HANDLE_BODY)
                        .key("onboarding/handle/body")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(card.build(k, ext))
        .child(skip_or_continue)
}
