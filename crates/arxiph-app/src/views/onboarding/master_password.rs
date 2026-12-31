// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Onboarding Step 3: Create and confirm master password with live strength meter and
//! unmistakable no-reset warning.

use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Field, TextInput};

use crate::onboarding_state::OnboardingState;
use crate::state::AppState;
use crate::views::components::field_card::strength_bar;
use crate::views::components::scroll_safe_disabled;

use super::{STEP_TITLE_STYLE, control_height};

/// Step 3: Master password creation, confirmation, live strength bar, and no-reset warning.
pub(super) fn step_view(ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    let input_h = control_height(k, compact);
    let has_error = ob.error_message.is_some();
    let input_border = if has_error {
        k.c.danger.fg
    } else if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        ext.border_control
    };

    let mut pw_builder = TextInput::new(&ob.password_edit)
        .height(input_h)
        .placeholder("Choose a strong master password")
        .label("Master password")
        .width(None)
        .invalid(has_error)
        .disabled(ob.creating_vault)
        .on_edit_opt(|s: &mut AppState| s.onboarding_mut().map(|o| &mut o.password_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(o) = s.onboarding_mut() {
                o.error_message = None;
                o.refresh_password_strength();
            }
        })
        .on_submit(|_s: &mut AppState, tx: &mut Tx| {
            tx.focus("onboarding/confirm-password", true);
        });
    if !ob.show_password {
        pw_builder = pw_builder.secure();
    }
    let pw_input = pw_builder
        .build(k)
        .key("onboarding/password")
        .fill(ext.surface_muted)
        .border(1.0, input_border)
        .radius(10.0)
        .grow(1.0)
        .min_w(0.0);

    let pw_toggle = scroll_safe_disabled(
        Button::new(if ob.show_password { "Hide" } else { "Show" })
            .icon(if ob.show_password {
                &icons::raw::EYE_OFF
            } else {
                &icons::raw::EYE
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .press_on_return(true)
            .on_press(|s: &mut AppState| {
                if let Some(o) = s.onboarding_mut() {
                    o.show_password = !o.show_password;
                    o.password_edit.set_secure(!o.show_password);
                }
            }),
        ob.creating_vault,
        ButtonVariant::Outline,
        k,
    )
    .build(k)
    .key("onboarding/toggle-password-vis")
    .h(input_h)
    .radius(10.0);

    let pw_row = row()
        .key("onboarding/password-row")
        .w_full()
        .items_center()
        .gap(8.0)
        .child(pw_input)
        .child(pw_toggle);

    let mut confirm_builder = TextInput::new(&ob.confirm_password_edit)
        .height(input_h)
        .placeholder("Confirm master password")
        .label("Confirm master password")
        .width(None)
        .invalid(has_error)
        .disabled(ob.creating_vault)
        .on_edit_opt(|s: &mut AppState| s.onboarding_mut().map(|o| &mut o.confirm_password_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(o) = s.onboarding_mut() {
                o.error_message = None;
            }
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| s.submit_onboarding_master_password(tx));
    if !ob.show_confirm_password {
        confirm_builder = confirm_builder.secure();
    }
    let confirm_input = confirm_builder
        .build(k)
        .key("onboarding/confirm-password")
        .fill(ext.surface_muted)
        .border(1.0, input_border)
        .radius(10.0)
        .grow(1.0)
        .min_w(0.0);

    let confirm_toggle = scroll_safe_disabled(
        Button::new(if ob.show_confirm_password {
            "Hide"
        } else {
            "Show"
        })
        .icon(if ob.show_confirm_password {
            &icons::raw::EYE_OFF
        } else {
            &icons::raw::EYE
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .press_on_return(true)
        .on_press(|s: &mut AppState| {
            if let Some(o) = s.onboarding_mut() {
                o.show_confirm_password = !o.show_confirm_password;
                o.confirm_password_edit.set_secure(!o.show_confirm_password);
            }
        }),
        ob.creating_vault,
        ButtonVariant::Outline,
        k,
    )
    .build(k)
    .key("onboarding/toggle-confirm-vis")
    .h(input_h)
    .radius(10.0);

    let confirm_row = row()
        .key("onboarding/confirm-password-row")
        .w_full()
        .items_center()
        .gap(8.0)
        .child(confirm_input)
        .child(confirm_toggle);

    let mut form = col()
        .key("onboarding/password-form")
        .w_full()
        .gap(12.0)
        .child(
            Field::new()
                .label("Master password")
                .control(pw_row)
                .build(k)
                .key("onboarding/password-field"),
        );

    let entering_shared = ob.password_required_only && ob.account_password_shared;
    if let Some(score) = ob.password_strength.filter(|_| !entering_shared) {
        form = form.child(
            row()
                .key("onboarding/strength-row")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    strength_bar(score, k)
                        .key("onboarding/strength-bar")
                        .w_full(),
                ),
        );
    }

    if !entering_shared {
        form = form.child(
            Field::new()
                .label("Confirm master password")
                .control(confirm_row)
                .build(k)
                .key("onboarding/confirm-password-field"),
        );
    }

    let submit_label = match (
        ob.creating_vault,
        ob.password_required_only,
        entering_shared,
    ) {
        (true, true, true) => "Unlocking...",
        (true, true, false) => "Protecting Vault...",
        (true, false, _) => "Creating Encrypted Vault...",
        (false, true, true) => "Unlock",
        (false, true, false) => "Create Master Password",
        (false, false, _) => "Create Vault & Continue",
    };
    let submit_btn = scroll_safe_disabled(
        Button::new(submit_label)
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Large)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_onboarding_master_password(tx)),
        ob.creating_vault,
        ButtonVariant::Contrast,
        k,
    )
    .build(k)
    .key("onboarding/create-vault-btn")
    .h(input_h)
    .radius(k.radius.md)
    .default_button();

    let back_btn = scroll_safe_disabled(
        Button::new("Back")
            .variant(ButtonVariant::GhostMuted)
            .control_size(if compact {
                ControlSize::Large
            } else {
                ControlSize::Regular
            })
            .icon(&icons::raw::CHEVRON_LEFT)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.onboarding_go_back(tx)),
        ob.creating_vault,
        ButtonVariant::GhostMuted,
        k,
    )
    .build(k)
    .key("onboarding/back-btn");

    // Mandatory master-password creation for a joined/legacy vault offers no way back.
    let footer = if ob.password_required_only {
        row()
            .key("onboarding/password-footer")
            .w_full()
            .pt(4.0)
            .items_center()
            .justify_end()
            .child(if compact {
                submit_btn.w_full()
            } else {
                submit_btn
            })
    } else if compact {
        col()
            .key("onboarding/password-footer")
            .w_full()
            .pt(4.0)
            .gap(8.0)
            .child(submit_btn.w_full())
            .child(back_btn.w_full())
    } else {
        row()
            .key("onboarding/password-footer")
            .w_full()
            .pt(4.0)
            .items_center()
            .justify_between()
            .gap(12.0)
            .child(back_btn)
            .child(submit_btn)
    };
    let title = if entering_shared {
        "Enter your master password"
    } else {
        "Create your master password"
    };
    let (subtitle, warning) = if entering_shared {
        (
            "Use the same master password as on your other devices. It is checked against your account and then protects the vault on this device.",
            "Arxiph has no server and never sees your master password. Changing it on any device updates all of them.",
        )
    } else if ob.password_required_only {
        (
            "No master password has been shared by your other devices yet. Create one now: it becomes your account's master password on every device.",
            "Arxiph has no server and never sees your master password. Your account's existing Recovery Kit stays valid.",
        )
    } else {
        (
            "This password locks your encrypted vault on this device using Argon2id.",
            "Arxiph has no server and never sees your master password. Next, you will save and confirm a 24-word Recovery Kit as your only offline backup.",
        )
    };

    col()
        .key("onboarding/step-master-password")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .key("onboarding/password-header")
                .w_full()
                .gap(4.0)
                .child(
                    text(title)
                        .key("onboarding/password-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(subtitle)
                        .key("onboarding/password-subtitle")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            Callout::warning()
                .title("Nobody can reset this password")
                .description(warning)
                .icon(&icons::raw::SHIELD_ALERT)
                .build(k)
                .key("onboarding/no-reset-warning")
                .w_full(),
        )
        .child(form)
        .child(footer)
}
