// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Faience Eclipse lock screen (`"lock/root"`): movable `38 pt` window-drag strip, frameless
//! centered lock hero with P2 Diamond Ring mark, subtle post-quantum badge (Ruling #4), master
//! password entry, biometric & security-key triggers, damped rejected-auth shake
//! (`ext.auth_reject_secs`), and Recovery Kit onboarding / offline lock-reset dialog.

use basepass_crypto::secret::ExposeSecret;
use basepass_theme::{BasePassExt, DISPLAY, Kit, brand, icons, metrics};
use rune::{Anim, Color, El, LiveRegion, ScrollSpec, TextStyle, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Field, TextArea, TextInput,
};

use crate::state::{AppState, LockedState, RecoveryModalMode};
use crate::views::components::{self, PillTone};

/// Lock-screen primary heading style (`28/34`, Space Grotesk 700, `-0.56 pt` tracking).
const LOCK_TITLE_STYLE: TextStyle = TextStyle::new(28.0, 700.0)
    .family(DISPLAY)
    .lh(34.0)
    .tracking(-0.56);

/// Centered lock hero maximum width in logical points (leaves `292 pt` inner width with `24 pt`
/// horizontal padding so `metrics::LOCK_INPUT_W` (`280 pt`) fits cleanly on desktop and shrinks
/// gracefully on narrow phones).
const LOCK_HERO_MAX_W: f32 = 340.0;

/// Full-detail P2 Diamond Ring mark size on the lock screen (`56 x 56 pt`).
const LOCK_BRAND_MARK_PT: f32 = 56.0;

/// Ambient radial glow radius behind the centered lock hero (`340 pt`).
const LOCK_GLOW_RADIUS_PT: f32 = 340.0;

/// Corner radius of the lock-screen master password input (`10 pt`).
const LOCK_INPUT_RADIUS_PT: f32 = 10.0;

/// Render the Faience Eclipse lock screen and mount any active Recovery Kit dialog, FIDO2 CTAP2
/// hardware security key prompt modal, or bottom-centered status toast into `layer`.
#[must_use]
pub fn view(
    state: &AppState,
    locked: &LockedState,
    titlebar_inset: f32,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let input_height = if k.touch_controls() {
        metrics::LOCK_INPUT_H.max(metrics::TOUCH_TARGET_MIN)
    } else {
        metrics::LOCK_INPUT_H
    };
    let has_error = locked.error_message.is_some();

    let header = col()
        .key("lock/header")
        .w_full()
        .min_w(0.0)
        .items_center()
        .gap(8.0)
        .child(
            brand::mark_l(k.dark, LOCK_BRAND_MARK_PT)
                .key("lock/brand-mark")
                .a11y_hidden(),
        )
        .child(
            text("BasePass")
                .key("lock/title")
                .role("heading")
                .font(k.text(LOCK_TITLE_STYLE))
                .color(k.c.text_strong)
                .truncate()
                .max_w_full(),
        )
        .child(
            col()
                .key("lock/vault-meta")
                .w_full()
                .min_w(0.0)
                .items_center()
                .gap(6.0)
                .child(
                    row()
                        .key("lock/subtitle")
                        .w_full()
                        .min_w(0.0)
                        .justify_center()
                        .items_center()
                        .child(
                            text(format!("{} · Private Base E2EE", state.vault_name))
                                .key("lock/vault-name")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .truncate()
                                .shrink()
                                .min_w(0.0)
                                .max_w_full(),
                        ),
                )
                .child(
                    components::status_pill(
                        "lock/pq-badge",
                        "X-Wing + ML-DSA-65",
                        Some(&icons::raw::SHIELD_CHECK),
                        PillTone::Muted,
                        k,
                        ext,
                    )
                    .max_w_full(),
                ),
        );

    let password_border = if has_error {
        k.c.danger.fg
    } else if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        ext.border_control
    };

    let mut password_input = TextInput::new(&locked.password_edit)
        .secure()
        .height(input_height)
        .placeholder("Master password")
        .label("Master password")
        .width(None)
        .invalid(has_error)
        .on_edit_opt(|s: &mut AppState| s.locked_mut().map(|l| &mut l.password_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(l) = s.locked_mut() {
                l.error_message = None;
            }
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| s.submit_password_unlock(tx))
        .build(k)
        .key("lock/password")
        .fill(ext.surface_muted)
        .border(1.0, password_border)
        .radius(LOCK_INPUT_RADIUS_PT)
        .w_full()
        .max_w(metrics::LOCK_INPUT_W);

    if has_error {
        password_input = password_input.described_by("lock/error");
    }

    let unlock_label = if locked.unlocking {
        "Unlocking..."
    } else {
        "Unlock"
    };
    let unlock_btn = Button::new(unlock_label)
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
        .disabled(locked.unlocking)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_password_unlock(tx))
        .build(k)
        .key("lock/unlock-btn")
        .w_full()
        .max_w(metrics::LOCK_INPUT_W)
        .h(input_height)
        .radius(k.radius.md)
        .default_button();

    let secondary_fill = k.c.layer_01;
    let bio_text = locked.biometric_label.clone();
    let bio_display = bio_text.clone();
    let biometric_btn = Button::new(bio_text)
        .label_with(move |font, ink| {
            text(bio_display)
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::Outline)
        .skin_with(move |skin| skin.fill(secondary_fill))
        .control_size(ControlSize::Regular)
        .disabled(!locked.biometric_available || locked.unlocking)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.trigger_biometric_unlock(tx))
        .build(k)
        .key("lock/biometric-btn")
        .max_w_full();

    let passkey_btn = Button::new("Security key")
        .label_with(|font, ink| {
            text("Security key")
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::Outline)
        .skin_with(move |skin| skin.fill(secondary_fill))
        .control_size(ControlSize::Regular)
        .disabled(!locked.passkey_available || locked.unlocking)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.trigger_passkey_unlock(tx))
        .build(k)
        .key("lock/passkey-btn")
        .max_w_full();

    let secondary_row = row()
        .key("lock/alt-triggers")
        .w_full()
        .max_w(metrics::LOCK_INPUT_W)
        .gap(8.0)
        .flex_wrap()
        .justify_center()
        .items_center()
        .child(biometric_btn)
        .child(passkey_btn);

    let recovery_font = k.ty.text_xsmall;
    let recovery_btn = Button::new("Lost everything? Use your recovery kit")
        .label_with(move |_font, ink| {
            text("Lost everything? Use your recovery kit")
                .font(recovery_font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(ButtonVariant::GhostFaint)
        .control_size(ControlSize::Regular)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.open_recovery_modal(RecoveryModalMode::ResetLock);
            tx.announce("Opened Recovery Kit dialog", LiveRegion::Polite);
        })
        .build(k)
        .key("lock/recovery-btn")
        .mt(2.0)
        .max_w_full();

    let mut card = col()
        .key("lock/card")
        .role("main")
        .label("Unlock BasePass Vault")
        .w_full()
        .max_w(LOCK_HERO_MAX_W)
        .px(24.0)
        .gap(12.0)
        .items_center()
        .offset(locked.reject_shake_offset, 0.0)
        .offset_motion(Anim::INSTANT)
        .child(header)
        .child(password_input);

    if let Some(err) = &locked.error_message {
        let err_border = if k.is_increased_contrast() {
            k.c.danger.border
        } else {
            k.alpha(k.c.danger.border, 0.40)
        };
        card = card.child(
            row()
                .key("lock/error")
                .role("alert")
                .live_region(LiveRegion::Assertive)
                .w_full()
                .max_w(metrics::LOCK_INPUT_W)
                .px(10.0)
                .py(7.0)
                .gap(6.0)
                .items_center()
                .radius(k.radius.md)
                .fill(k.c.danger.bg)
                .border(1.0, err_border)
                .child(
                    icons::triangle_alert(k.text_size(14.0), k.c.danger.icon)
                        .key("lock/error-icon")
                        .a11y_hidden(),
                )
                .child(
                    text(err.as_str())
                        .key("lock/error-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.danger.fg)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }

    card = card
        .child(unlock_btn)
        .child(secondary_row)
        .child(recovery_btn);

    if locked.recovery_modal.confirmed {
        layer.push(
            row()
                .key("lock/toast-overlay")
                .pin(Some(0.0), None, Some(0.0), Some(20.0))
                .justify_center()
                .px(12.0)
                .wheel_passes_below()
                .child(
                    components::status_pill(
                        "lock/recovery-confirmed-toast",
                        "Recovery Kit verified",
                        Some(&icons::raw::CIRCLE_CHECK),
                        PillTone::Success,
                        k,
                        ext,
                    )
                    .role("status")
                    .live_region(LiveRegion::Polite),
                ),
        );
    }

    if locked.recovery_modal.open {
        build_recovery_dialog(locked, k, ext, layer);
    }
    if state.desktop.ctap_prompt.is_some() {
        crate::desktop::ctap_prompt::dialog_view(state, k, ext, layer);
    }

    col()
        .key("lock/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .radial_gradient(
            [0.5, 0.36],
            LOCK_GLOW_RADIUS_PT,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(components::titlebar::drag_strip(
            "lock/titlebar-drag",
            titlebar_inset,
        ))
        .child(
            col()
                .key("lock/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("lock/viewport")
                        .w_full()
                        .min_h_frac(1.0)
                        .center()
                        .px(12.0)
                        .pt(24.0)
                        .pb(34.0)
                        .child(card),
                ),
        )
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
                                .on_submit(|s: &mut AppState, tx: &mut Tx| {
                                    s.submit_recovery_modal(tx);
                                })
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
                let well = components::field_card("recovery/words-well")
                    .well()
                    .gap(6.0)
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
                                components::status_pill(
                                    "recovery/bip39-badge",
                                    "24-Word BIP-39",
                                    None,
                                    PillTone::Accent,
                                    k,
                                    ext,
                                )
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
                    )
                    .build(k, ext);

                let mut confirm_row = row()
                    .key("recovery/confirm-row")
                    .w_full()
                    .flex_wrap()
                    .gap(8.0);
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
                            .min_w(96.0)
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
        .fit()
        .body_padded(true)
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
