// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Faience Eclipse lock screen (`"lock/root"`): master password entry, biometric & passkey
//! triggers, damped rejected-auth shake (`ext.auth_reject_secs`), and Recovery Kit onboarding /
//! offline lock-reset dialog.

use basepass_crypto::secret::ExposeSecret;
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{Anim, Color, Cx, El, LiveRegion, ScrollSpec, Tx, col, el, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Field,
    TextArea, TextInput,
};

use crate::responsive_state::{LayoutClass, MOBILE_TOUCH_TARGET_PT, effective_layout_class};
use crate::state::{AppState, LockedState, RecoveryModalMode};

/// Render the Faience Eclipse lock screen and mount any active Recovery Kit or FIDO2 CTAP2
/// hardware security key prompt modal into `layer`.
#[must_use]
pub fn view(
    state: &AppState,
    locked: &LockedState,
    cx: &mut Cx<AppState>,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let layout_class = effective_layout_class(cx.window_width(), state.responsive.forced_class);
    let is_compact = layout_class == LayoutClass::Compact;
    let stack_controls = is_compact || k.text_scale() > 1.25;
    let safe = cx
        .safe_area()
        .map(|v| if v.is_finite() { v.max(0.0) } else { 0.0 });

    let corona = el()
        .key("lock/corona")
        .size(96.0, 96.0)
        .radius(48.0)
        .center()
        .radial_gradient(
            [0.5, 0.5],
            48.0_f32,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(
            el().key("lock/emblem")
                .size(56.0, 56.0)
                .radius(28.0)
                .fill(k.c.layer_01)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .center()
                .child(icons::lock(26.0, k.c.icon_accent).key("lock/emblem-icon")),
        );

    let header = col()
        .key("lock/header")
        .w_full()
        .min_w(0.0)
        .items_center()
        .gap(6.0)
        .child(corona)
        .child(
            text("BasePass")
                .key("lock/title")
                .role("heading")
                .font(ext.display_h1)
                .color(k.c.text_strong)
                .truncate()
                .max_w_full(),
        )
        .child(
            row()
                .key("lock/vault-meta")
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .justify_center()
                .items_center()
                .child(
                    text(state.vault_name.clone())
                        .key("lock/vault-name")
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .min_w(0.0)
                        .truncate()
                        .shrink()
                        .max_w_full(),
                )
                .child(
                    Badge::new("PQ X-Wing + ML-DSA-65")
                        .variant(BadgeVariant::Subtle)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .truncate()
                        .build(k)
                        .key("lock/pq-badge")
                        .max_w_full(),
                ),
        );

    let password_input = TextInput::new(&locked.password_edit)
        .secure()
        .large()
        .placeholder("Master password")
        .label("Master password")
        .width(None)
        .invalid(locked.error_message.is_some())
        .on_edit_opt(|s: &mut AppState| s.locked_mut().map(|l| &mut l.password_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(l) = s.locked_mut() {
                l.error_message = None;
            }
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| s.submit_password_unlock(tx))
        .build(k)
        .key("lock/password");

    let password_field = Field::new()
        .label("Master password")
        .control(password_input)
        .error_opt(locked.error_message.as_deref())
        .build(k)
        .key("lock/password-field");

    let unlock_label = if locked.unlocking {
        "Unlocking..."
    } else {
        "Unlock Vault"
    };
    let mut unlock_btn = Button::new(unlock_label)
        .label_with(move |font, ink| {
            text(unlock_label)
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::Contrast)
        .control_size(ControlSize::Large)
        .icon(&icons::raw::LOCK_OPEN)
        .disabled(locked.unlocking)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_password_unlock(tx))
        .build(k)
        .key("lock/unlock-btn")
        .w_full()
        .max_w_full()
        .default_button();
    if is_compact {
        unlock_btn = unlock_btn.min_h(MOBILE_TOUCH_TARGET_PT);
    }

    let bio_text = locked.biometric_label.clone();
    let bio_display = bio_text.clone();
    let mut biometric_btn = Button::new(bio_text)
        .label_with(move |font, ink| {
            text(bio_display)
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::FINGERPRINT_PATTERN)
        .disabled(!locked.biometric_available || locked.unlocking)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.trigger_biometric_unlock(tx))
        .build(k)
        .key("lock/biometric-btn")
        .max_w_full();
    if is_compact {
        biometric_btn = biometric_btn.min_h(MOBILE_TOUCH_TARGET_PT);
    }

    let mut passkey_btn = Button::new("Passkey PRF")
        .label_with(|font, ink| {
            text("Passkey PRF")
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::KEY_ROUND)
        .disabled(!locked.passkey_available || locked.unlocking)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.trigger_passkey_unlock(tx))
        .build(k)
        .key("lock/passkey-btn")
        .max_w_full();
    if is_compact {
        passkey_btn = passkey_btn.min_h(MOBILE_TOUCH_TARGET_PT);
    }

    let secondary_row = if stack_controls {
        col()
            .key("lock/alt-triggers")
            .w_full()
            .gap(8.0)
            .child(biometric_btn.w_full())
            .child(passkey_btn.w_full())
    } else {
        row()
            .key("lock/alt-triggers")
            .w_full()
            .gap(8.0)
            .child(biometric_btn.grow(1.0).min_w(0.0))
            .child(passkey_btn.grow(1.0).min_w(0.0))
    };

    let mut recovery_btn = Button::new("Recovery Kit")
        .label_with(|font, ink| {
            text("Recovery Kit")
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::QR_CODE)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.open_recovery_modal(RecoveryModalMode::ResetLock);
            tx.announce("Opened Recovery Kit dialog", LiveRegion::Polite);
        })
        .build(k)
        .key("lock/recovery-btn")
        .max_w_full();
    if is_compact {
        recovery_btn = recovery_btn.min_h(MOBILE_TOUCH_TARGET_PT);
    }

    let mut onboarding_btn = Button::new("Setup / Verify Kit")
        .label_with(|font, ink| {
            text("Setup / Verify Kit")
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::SHIELD)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.open_recovery_modal(RecoveryModalMode::OnboardingConfirm);
            tx.announce(
                "Opened Recovery Kit verification dialog",
                LiveRegion::Polite,
            );
        })
        .build(k)
        .key("lock/recovery-setup-btn")
        .max_w_full();
    if is_compact {
        onboarding_btn = onboarding_btn.min_h(MOBILE_TOUCH_TARGET_PT);
    }

    let footer_row = if stack_controls {
        col()
            .key("lock/footer-actions")
            .w_full()
            .gap(4.0)
            .child(recovery_btn.w_full())
            .child(onboarding_btn.w_full())
    } else {
        row()
            .key("lock/footer-actions")
            .w_full()
            .justify_between()
            .items_center()
            .child(recovery_btn)
            .child(onboarding_btn)
    };

    let card = col()
        .key("lock/card")
        .role("main")
        .label("Unlock BasePass Vault")
        .w(crate::responsive_state::adapt_lock_screen_width(
            cx.window_width(),
            cx.safe_area(),
        ))
        .max_w(440.0)
        .padding(if stack_controls { 16.0 } else { 28.0 })
        .gap(if stack_controls { 12.0 } else { 16.0 })
        .radius(k.radius.xl)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .offset(locked.reject_shake_offset, 0.0)
        .offset_motion(Anim::INSTANT)
        .child(header)
        .child(password_field)
        .child(unlock_btn)
        .child(secondary_row)
        .child(Divider::horizontal().build(k).key("lock/divider"))
        .child(footer_row);

    if locked.recovery_modal.open {
        build_recovery_dialog(locked, k, ext, layer);
    }
    if state.desktop.ctap_prompt.is_some() {
        crate::desktop::ctap_prompt::dialog_view(state, k, ext, layer);
    }

    if stack_controls {
        let mut root = col()
            .key("lock/root")
            .w_full()
            .h_full()
            .min_h(0.0)
            .fill(k.c.bg_base);
        if safe[0] <= 0.0 {
            root = root.child(
                el().key("lock/titlebar-drag")
                    .w_full()
                    .h(38.0)
                    .window_drag(),
            );
        }
        root.child(
            col()
                .key("lock/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("lock/root-inner")
                        .w_full()
                        .items_center()
                        .pt(safe[0] + 16.0)
                        .pb(safe[2] + 16.0)
                        .pl(safe[3] + 16.0)
                        .pr(safe[1] + 16.0)
                        .window_drag()
                        .child(card.no_window_drag()),
                ),
        )
    } else {
        col()
            .key("lock/root")
            .w_full()
            .h_full()
            .center()
            .padding(24.0)
            .fill(k.c.bg_base)
            .window_drag()
            .child(card.no_window_drag())
    }
}

fn build_recovery_dialog(locked: &LockedState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) {
    let modal = &locked.recovery_modal;
    let is_reset = modal.mode == RecoveryModalMode::ResetLock;

    let mode_tabs = row()
        .key("recovery/mode-tabs")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .child(
            Button::new("Unlock with Kit")
                .variant(if is_reset {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .press_on_return(true)
                .on_press(|s: &mut AppState| s.open_recovery_modal(RecoveryModalMode::ResetLock))
                .build(k)
                .key("recovery/tab-reset"),
        )
        .child(
            Button::new("3-Word Onboarding")
                .variant(if !is_reset {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    s.open_recovery_modal(RecoveryModalMode::OnboardingConfirm);
                })
                .build(k)
                .key("recovery/tab-onboard"),
        );

    let mut body = col()
        .key("recovery/body")
        .w_full()
        .gap(12.0)
        .child(mode_tabs);

    if let Some(err) = &modal.error_message {
        body = body.child(
            Callout::danger()
                .title("Recovery Kit Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("recovery/error"),
        );
    }

    match modal.mode {
        RecoveryModalMode::ResetLock => {
            body = body
                .child(
                    text("Enter your 24-word BIP-39 Private Base Recovery Kit phrase to reset your vault lock offline.")
                        .key("recovery/reset-help")
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(
                    Field::new()
                        .label("24-word Recovery Phrase")
                        .control(
                            TextArea::new(&modal.reset_words_edit)
                                .secure()
                                .rows(4)
                                .width(None)
                                .label("24-word Recovery Phrase")
                                .placeholder("word1 word2 word3 ... word24")
                                .return_inserts_newline(false)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.locked_mut()
                                        .map(|l| &mut l.recovery_modal.reset_words_edit)
                                })
                                .on_submit(|s: &mut AppState, tx: &mut Tx| s.submit_recovery_modal(tx))
                                .build(k)
                                .key("recovery/reset-input"),
                        )
                        .build(k)
                        .key("recovery/reset-field"),
                );
        }
        RecoveryModalMode::OnboardingConfirm => {
            if let Some(artifact) = &modal.artifact {
                let positions = artifact.confirmation_positions;
                let well = col()
                    .key("recovery/words-well")
                    .w_full()
                    .padding(12.0)
                    .gap(6.0)
                    .radius(k.radius.lg)
                    .fill(k.c.layer_03)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(
                        row()
                            .key("recovery/fp-row")
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .justify_between()
                            .items_center()
                            .child(
                                text(format!("Fingerprint: {}", artifact.fingerprint))
                                    .key("recovery/fingerprint")
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(
                                Badge::new("24-Word BIP-39")
                                    .variant(BadgeVariant::Accent)
                                    .truncate()
                                    .build(k)
                                    .key("recovery/bip39-badge")
                                    .max_w_full(),
                            ),
                    )
                    .child(
                        text(artifact.words.expose_secret().to_owned())
                            .key("recovery/words-text")
                            .font(ext.secret_mono)
                            .color(ext.secret_alpha)
                            .wrap()
                            .w_full(),
                    );

                let mut confirm_row = row().key("recovery/confirm-row").w_full().gap(8.0);
                for (slot_idx, pos) in positions.into_iter().enumerate() {
                    let label = format!("Word #{pos}");
                    let key_name = format!("recovery/confirm-{slot_idx}");
                    let field_key = format!("recovery/confirm-field-{slot_idx}");
                    let input = TextInput::new(&modal.confirm_word_edits[slot_idx])
                        .label(label.clone())
                        .placeholder(format!("#{pos}"))
                        .width(None)
                        .on_edit_opt(move |s: &mut AppState| {
                            s.locked_mut()
                                .map(|l| &mut l.recovery_modal.confirm_word_edits[slot_idx])
                        })
                        .build(k)
                        .key(key_name);
                    confirm_row = confirm_row.child(
                        col()
                            .key(field_key)
                            .grow(1.0)
                            .min_w(0.0)
                            .child(Field::new().label(label).control(input).build(k)),
                    );
                }

                body = body
                    .child(well)
                    .child(
                        text("Confirm three words from your Recovery Kit to prove you have stored it safely offline.")
                            .key("recovery/confirm-help")
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    )
                    .child(confirm_row);
            } else {
                body = body.child(
                    text("Preparing Private Base Recovery Kit...")
                        .key("recovery/loading")
                        .font(k.ty.ui)
                        .color(k.c.text_muted),
                );
            }
        }
    }

    let submit_text = if is_reset {
        "Reset Lock & Unlock"
    } else {
        "Confirm Recovery Kit"
    };

    let footer = row()
        .key("recovery/footer-buttons")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(l) = s.locked_mut() {
                        l.recovery_modal.clear_and_close();
                    }
                })
                .build(k)
                .key("recovery/cancel-btn"),
        )
        .child(
            Button::new(submit_text)
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_recovery_modal(tx))
                .build(k)
                .key("recovery/submit-btn"),
        );

    Dialog::new("lock/recovery-dialog", "Private Base Recovery Kit")
        .content_key("lock/recovery-dialog")
        .description("Zero-knowledge offline vault recovery and 3-word confirmation.")
        .open(true)
        .width(520.0)
        .body_scrollable(true)
        .child(body)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(l) = s.locked_mut() {
                l.recovery_modal.clear_and_close();
            }
        })
        .build(k, layer);
}
