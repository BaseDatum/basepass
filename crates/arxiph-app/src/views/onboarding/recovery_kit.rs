// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Onboarding Step 4: Mandatory 24-word Recovery Kit display, QR + Save PDF, and 3-word
//! confirmation.
//!
//! By construction:
//! - No Skip button, no Close button, no Escape-to-dismiss.
//! - Back button is ONLY shown before the vault/kit exists; once generated (or resumed after a
//!   quit/crash), there is no way backward or into the workspace until all 3 confirmation words
//!   match.
//! - Plaintext copy of the 24 words is disabled (non-selectable grid, no copy button).

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::ExposeSecret;
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, FileDialogOptions, GridTrack, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Field, TextInput};
use zeroize::Zeroizing;

use crate::onboarding_state::OnboardingState;
use crate::state::AppState;
use crate::views::components::{self, PillTone, field_card, scroll_safe_disabled};
use crate::views::totp_well;
use crate::worker::WorkerCommand;

use super::{STEP_TITLE_STYLE, control_height};

/// Step 4: Mandatory Recovery Kit view.
pub(super) fn step_view(ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    let input_h = control_height(k, compact);

    let mut content = col()
        .key("onboarding/step-recovery-kit")
        .w_full()
        .gap(if compact { 10.0 } else { 14.0 })
        .child(
            col()
                .key("onboarding/recovery-header")
                .w_full()
                .gap(4.0)
                .child(
                    text("Save your Recovery Kit")
                        .key("onboarding/recovery-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Write down these 24 words or save the PDF offline. Without your master password or Recovery Kit, your vault cannot be recovered.")
                        .key("onboarding/recovery-subtitle")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );

    if ob.resumed_for_recovery_kit {
        content = content.child(
            Callout::info()
                .title("Resume Recovery Kit Confirmation")
                .description("Your vault was created, but your Recovery Kit has not been confirmed yet. Confirm three words below to unlock your workspace.")
                .icon(&icons::raw::SHIELD_ALERT)
                .build(k)
                .key("onboarding/recovery-resumed-callout")
                .w_full(),
        );
    }

    if let Some(artifact) = &ob.recovery_artifact {
        let positions = artifact.confirmation_positions;
        let pdf_bytes = Zeroizing::new(artifact.pdf_bytes.clone());
        let pdf_empty = pdf_bytes.is_empty();
        let qr_size = if compact { 88.0 } else { 140.0 };
        let qr_el = QrMatrix::encode_secret(&artifact.qr_text, ErrorCorrection::Medium)
            .ok()
            .map(|matrix| {
                totp_well::qr_canvas(&matrix, qr_size, "Private Base Recovery Kit QR code", k)
            });

        let words_grid = build_numbered_words_grid(
            "onboarding/recovery",
            artifact.words.expose_secret(),
            compact,
            k,
            ext,
        );

        let save_pdf_btn = scroll_safe_disabled(
            Button::new("Save PDF")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::DOWNLOAD)
                .press_on_return(true)
                .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                    let bytes_to_save = pdf_bytes.clone();
                    let mut opts = FileDialogOptions::new()
                        .add_to_recent(false)
                        .filter("PDF Document", &["pdf"]);
                    opts.title = "Save Arxiph Recovery Kit PDF".into();
                    opts.file_name = Some("arxiph-recovery-kit.pdf".into());
                    tx.save_file(opts, move |s: &mut AppState, res, tx: &mut Tx| match res {
                        Ok(Some(dest)) => {
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::WritePrivateFile {
                                    dest_path: dest,
                                    bytes: bytes_to_save.clone(),
                                    label: "Recovery Kit PDF".to_owned(),
                                });
                                tx.announce("Saving Recovery Kit PDF...", LiveRegion::Polite);
                            } else if let Some(o) = s.onboarding_mut() {
                                o.pdf_saved_path = Some(dest);
                                o.status_message = Some("Recovery Kit PDF ready.".to_owned());
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            if let Some(o) = s.onboarding_mut() {
                                o.error_message = Some(err.to_string());
                            }
                        }
                    });
                }),
            pdf_empty,
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("onboarding/save-pdf-btn");

        let no_copy_note = text(
            "Clipboard copy is disabled for your 24-word phrase. Write it down or save the PDF offline.",
        )
        .key("onboarding/recovery-no-copy-note")
        .font(k.ty.text_xsmall)
        .color(k.c.text_faint)
        .wrap()
        .w_full();

        let well = if compact {
            let mut qr_and_actions = row()
                .key("onboarding/recovery-qr-row")
                .w_full()
                .gap(10.0)
                .items_center();
            if let Some(qr) = qr_el {
                qr_and_actions = qr_and_actions.child(
                    col()
                        .key("onboarding/recovery-qr-box")
                        .items_center()
                        .gap(3.0)
                        .child(qr)
                        .child(
                            text("Offline QR")
                                .key("onboarding/recovery-qr-caption")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .nowrap(),
                        ),
                );
            }
            qr_and_actions = qr_and_actions.child(
                col()
                    .key("onboarding/recovery-compact-meta")
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(6.0)
                    .child(save_pdf_btn.w_full())
                    .child(no_copy_note),
            );

            field_card("onboarding/recovery-well")
                .well()
                .gap(8.0)
                .child(
                    row()
                        .key("onboarding/recovery-meta-row")
                        .w_full()
                        .gap(6.0)
                        .justify_between()
                        .items_center()
                        .child(
                            text(artifact.fingerprint.clone())
                                .key("onboarding/recovery-fingerprint")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            components::status_pill(
                                "onboarding/recovery-bip39-badge",
                                "24-Word BIP-39",
                                None,
                                PillTone::Accent,
                                k,
                                ext,
                            )
                            .max_w_full(),
                        ),
                )
                .child(words_grid)
                .child(qr_and_actions)
        } else {
            let mut split = row()
                .key("onboarding/recovery-words-qr")
                .w_full()
                .gap(14.0)
                .items_center()
                .child(words_grid.grow(1.0).min_w(0.0));
            if let Some(qr) = qr_el {
                split = split.child(
                    col()
                        .key("onboarding/recovery-qr-row")
                        .items_center()
                        .gap(4.0)
                        .child(qr)
                        .child(
                            text("Offline QR")
                                .key("onboarding/recovery-qr-caption")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .nowrap(),
                        ),
                );
            }

            field_card("onboarding/recovery-well")
                .well()
                .gap(8.0)
                .child(
                    row()
                        .key("onboarding/recovery-meta-row")
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .child(
                            text(artifact.fingerprint.clone())
                                .key("onboarding/recovery-fingerprint")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            row()
                                .key("onboarding/recovery-kit-actions")
                                .gap(6.0)
                                .items_center()
                                .child(
                                    components::status_pill(
                                        "onboarding/recovery-bip39-badge",
                                        "24-Word BIP-39",
                                        None,
                                        PillTone::Accent,
                                        k,
                                        ext,
                                    )
                                    .max_w_full(),
                                )
                                .child(save_pdf_btn),
                        ),
                )
                .child(split)
                .child(no_copy_note)
        };

        let confirm_cols = [
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
        ];
        let mut confirm_inputs = col()
            .key("onboarding/confirm-row")
            .w_full()
            .grid_columns(&confirm_cols)
            .gap(if compact { 6.0 } else { 10.0 });

        for (slot_idx, pos) in positions.into_iter().enumerate() {
            let label = format!("Word #{pos}");
            let input_key = format!("onboarding/confirm-{slot_idx}");
            let field_key = format!("onboarding/confirm-field-{slot_idx}");
            let next_key = match slot_idx {
                0 => Some("onboarding/confirm-1"),
                1 => Some("onboarding/confirm-2"),
                _ => None,
            };
            let input = TextInput::new(&ob.confirm_word_edits[slot_idx])
                .label(label.clone())
                .placeholder(format!("Word #{pos}"))
                .height(if compact {
                    arxiph_theme::metrics::TOUCH_TARGET_MIN
                } else {
                    input_h
                })
                .width(None)
                .disabled(ob.confirming_kit)
                .on_edit_opt(move |s: &mut AppState| {
                    s.onboarding_mut()
                        .map(|o| &mut o.confirm_word_edits[slot_idx])
                })
                .on_change(|s: &mut AppState, _tx| {
                    if let Some(o) = s.onboarding_mut() {
                        o.error_message = None;
                    }
                })
                .on_submit(move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(next) = next_key {
                        tx.focus(next, true);
                    } else {
                        s.submit_onboarding_recovery_confirm(tx);
                    }
                })
                .build(k)
                .key(input_key)
                .w_full();

            confirm_inputs = confirm_inputs.child(
                col()
                    .key(field_key)
                    .w_full()
                    .min_w(0.0)
                    .child(Field::new().label(label).control(input).build(k)),
            );
        }

        let all_words_entered = ob
            .confirm_word_edits
            .iter()
            .all(|e| !e.text.trim().is_empty());
        let confirm_variant = if all_words_entered {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        };
        let confirm_btn = scroll_safe_disabled(
            Button::new(if ob.confirming_kit {
                "Confirming Recovery Kit..."
            } else {
                "Confirm Recovery Kit"
            })
            .variant(confirm_variant)
            .control_size(ControlSize::Large)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_onboarding_recovery_confirm(tx)),
            ob.confirming_kit,
            confirm_variant,
            k,
        )
        .build(k)
        .key("onboarding/confirm-kit-btn")
        .w_full()
        .h(if compact {
            arxiph_theme::metrics::TOUCH_TARGET_MIN
        } else {
            input_h
        })
        .radius(k.radius.md)
        .default_button();

        content = content.child(well.build(k, ext)).child(
            col()
                .key("onboarding/confirm-section")
                .w_full()
                .gap(10.0)
                .child(
                    text(
                        "Confirm three words from your Recovery Kit to prove you saved it offline:",
                    )
                    .key("onboarding/confirm-prompt")
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
                )
                .child(confirm_inputs)
                .child(confirm_btn),
        );
    } else {
        let mut loading_card = field_card("onboarding/recovery-loading-card")
            .well()
            .gap(10.0)
            .child(
                text("Preparing your 24-word Private Base Recovery Kit...")
                    .key("onboarding/recovery-loading")
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        if ob.can_go_back() {
            loading_card = loading_card.child(
                Button::new("Back to Master Password")
                    .variant(ButtonVariant::Outline)
                    .icon(&icons::raw::CHEVRON_LEFT)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.onboarding_go_back(tx))
                    .build(k)
                    .key("onboarding/back-btn"),
            );
        }
        content = content.child(loading_card.build(k, ext));
    }

    content
}

/// Render the 24 BIP-39 words as a clean, non-selectable numbered grid (4 cols on desktop/tablet,
/// 3 compact cols on phone) so plaintext clipboard selection/copy is disabled and all 24 words +
/// QR + confirmation inputs fit cleanly on mobile screens.
pub(crate) fn build_numbered_words_grid(
    key_prefix: &str,
    words_phrase: &str,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let cols: &[GridTrack] = if compact {
        &[
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
        ]
    } else {
        &[
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
            GridTrack::new(0.0, 1.0),
        ]
    };
    let cell_border = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut grid = col()
        .key(format!("{key_prefix}-words-grid"))
        .w_full()
        .grid_columns(cols)
        .gap(if compact { 4.0 } else { 5.0 });

    for (idx, word) in words_phrase.split_whitespace().enumerate() {
        let num = idx + 1;
        grid = grid.child(
            row()
                .key(format!("{key_prefix}-word/{num}"))
                .w_full()
                .min_w(0.0)
                .px(if compact { 5.0 } else { 7.0 })
                .py(if compact { 3.0 } else { 4.0 })
                .gap(if compact { 4.0 } else { 5.0 })
                .items_center()
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, cell_border)
                .child(
                    text(format!("{num:02}"))
                        .key(format!("{key_prefix}-word-num/{num}"))
                        .font(if compact {
                            k.ty.text_xsmall
                        } else {
                            ext.ui_tabular
                        })
                        .color(k.c.text_faint)
                        .nowrap(),
                )
                .child(
                    text(word.to_owned())
                        .key(format!("{key_prefix}-word-val/{num}"))
                        .font(if compact {
                            k.ty.text_xsmall
                        } else {
                            ext.secret_mono
                        })
                        .color(ext.secret_alpha)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );
    }

    grid
}
