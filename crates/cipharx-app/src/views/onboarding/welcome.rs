// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Onboarding Step 1 (Welcome), Step 2 (Create or Join), and Step 2b (Join from another device).

use cipharx_core::qr::{ErrorCorrection, QrMatrix};
use cipharx_theme::{CipharxExt, Kit, brand, icons};
use rune::{Align, El, LiveRegion, Tx, col, el, icon, row, text};
use rune_kit_core::{Button, ButtonVariant, ControlSize};

use crate::onboarding_state::{OnboardingState, OnboardingStep};
use crate::state::AppState;
use crate::views::components::{self, PillTone, field_card, scroll_safe_disabled};
use crate::views::totp_well;

use super::{STEP_TITLE_STYLE, WELCOME_WORDMARK_STYLE, control_height};

/// Step 1: Welcome hero — eclipse mark, two-tone CiphArx wordmark, one sentence, one primary CTA.
pub(super) fn welcome_step(k: &Kit, ext: &CipharxExt, compact: bool) -> El {
    let mark_size = if compact { 68.0 } else { 76.0 };
    let cta_h = control_height(k, compact);

    col()
        .key("onboarding/step-welcome")
        .w_full()
        .items_center()
        .gap(16.0)
        .pt(6.0)
        .pb(4.0)
        .child(
            brand::mark_l(k.dark, mark_size)
                .key("onboarding/brand-mark")
                .a11y_hidden(),
        )
        .child(
            brand::wordmark_styled(k, k.text(WELCOME_WORDMARK_STYLE))
                .key("onboarding/wordmark")
                .role("heading"),
        )
        .child(
            text("Local-first, post-quantum encrypted passwords.\nNo account, no server.")
                .key("onboarding/welcome-tagline")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .align(Align::Center)
                .wrap()
                .w_full()
                .max_w(380.0),
        )
        .child(
            components::status_pill(
                "onboarding/pq-badge",
                "X-Wing + ML-DSA-65",
                Some(&icons::raw::SHIELD_CHECK),
                PillTone::Muted,
                k,
                ext,
            )
            .max_w_full(),
        )
        .child(
            Button::new("Get Started")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Large)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(ob) = s.onboarding_mut() {
                        ob.error_message = None;
                        ob.status_message = None;
                        ob.step = OnboardingStep::ChoosePath;
                    }
                    tx.announce(
                        "Choose whether to create a new vault or join from another device",
                        LiveRegion::Polite,
                    );
                })
                .build(k)
                .key("onboarding/welcome-continue-btn")
                .w_full()
                .max_w(280.0)
                .h(cta_h)
                .radius(k.radius.md)
                .mt(8.0)
                .default_button(),
        )
}

/// Step 2: Choose between "Create a new vault" or "Join from another device".
pub(super) fn choose_step(k: &Kit, ext: &CipharxExt, compact: bool) -> El {
    let border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let create_card = option_card(
        "onboarding/choose-create-btn",
        "Create a new vault",
        "Set a master password and save a 24-word Recovery Kit for offline recovery.",
        &icons::raw::SHIELD_CHECK,
        border,
        k,
        ext,
        |s: &mut AppState, tx: &mut Tx| {
            if let Some(ob) = s.onboarding_mut() {
                ob.error_message = None;
                ob.status_message = None;
                ob.step = OnboardingStep::MasterPassword;
            }
            tx.focus_when_shown("onboarding/password", true);
            tx.announce("Create your master password", LiveRegion::Polite);
        },
    );

    let join_card = option_card(
        "onboarding/choose-join-btn",
        "Join from another device",
        "Approve this device from an existing unlocked CiphArx device using a QR code and 4-word SAS check.",
        &icons::raw::QR_CODE,
        border,
        k,
        ext,
        |s: &mut AppState, tx: &mut Tx| {
            s.start_onboarding_join(tx);
        },
    );

    col()
        .key("onboarding/step-choose")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .key("onboarding/choose-header")
                .w_full()
                .gap(4.0)
                .child(
                    text("Set up your vault")
                        .key("onboarding/choose-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Start fresh on this device, or link an existing CiphArx vault.")
                        .key("onboarding/choose-subtitle")
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(create_card)
        .child(join_card)
        .child(
            row()
                .key("onboarding/choose-footer")
                .w_full()
                .pt(4.0)
                .justify_start()
                .child(
                    Button::new("Back")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(if compact {
                            ControlSize::Large
                        } else {
                            ControlSize::Regular
                        })
                        .icon(&icons::raw::CHEVRON_LEFT)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| s.onboarding_go_back(tx))
                        .build(k)
                        .key("onboarding/back-btn"),
                ),
        )
}

/// Step 2b: Join from another device inside the guided frame (QR + 4-word SAS -> Step 7).
pub(super) fn join_step(ob: &OnboardingState, k: &Kit, ext: &CipharxExt, compact: bool) -> El {
    let qr_size = if compact { 164.0 } else { 196.0 };

    let mut content = col()
        .key("onboarding/step-join")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .key("onboarding/join-header")
                .w_full()
                .gap(4.0)
                .child(
                    text("Join from another device")
                        .key("onboarding/join-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("On your existing unlocked CiphArx device, open Settings -> Security -> Recovery Center -> Approve New Device and scan or paste this code. Your existing account Recovery Kit remains active; no second kit is created.")
                        .key("onboarding/join-subtitle")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );

    if let Some(uri) = &ob.qr_request_uri {
        let qr_el = QrMatrix::encode_str(uri, ErrorCorrection::Medium)
            .ok()
            .map(|matrix| totp_well::qr_canvas(&matrix, qr_size, "Device approval QR code", k));
        let sas_el = if let Some(words) = &ob.qr_sas_words {
            let mut chips = row()
                .key("onboarding/join-sas-words")
                .w_full()
                .justify_center()
                .items_center()
                .flex_wrap()
                .gap(6.0);
            for (idx, word) in words.iter().enumerate() {
                chips = chips.child(
                    row()
                        .key(format!("onboarding/join-sas-word/{idx}"))
                        .px(9.0)
                        .py(4.0)
                        .radius(6.0)
                        .fill(k.c.bg_base)
                        .border(1.0, k.c.border_muted)
                        .child(
                            text(word.clone())
                                .key(format!("onboarding/join-sas-word-text/{idx}"))
                                .font(ext.secret_mono)
                                .color(k.c.text_accent)
                                .nowrap(),
                        ),
                );
            }
            chips
        } else {
            text("Awaiting 4-word SAS verification...")
                .key("onboarding/join-sas-words")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .align(Align::Center)
                .wrap()
                .w_full()
        };
        let uri_copy = uri.clone();

        let mut qr_card = field_card("onboarding/join-qr-card").well().gap(10.0);
        if let Some(qr) = qr_el {
            qr_card = qr_card.child(
                row()
                    .key("onboarding/join-qr-wrap")
                    .w_full()
                    .justify_center()
                    .child(qr),
            );
        }
        qr_card = qr_card
            .child(
                col()
                    .key("onboarding/join-sas-box")
                    .w_full()
                    .items_center()
                    .gap(6.0)
                    .child(
                        text("4-WORD VERIFICATION CODE (SAS)")
                            .key("onboarding/join-sas-label")
                            .font(ext.section_label)
                            .color(k.c.text_faint)
                            .nowrap(),
                    )
                    .child(sas_el),
            )
            .child(
                row()
                    .key("onboarding/join-copy-row")
                    .w_full()
                    .justify_center()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        Button::new("Copy Request Code")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::COPY)
                            .press_on_return(true)
                            .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                tx.copy(uri_copy.clone());
                                tx.announce(
                                    "Copied device approval request code",
                                    LiveRegion::Polite,
                                );
                            })
                            .build(k)
                            .key("onboarding/join-copy-btn"),
                    )
                    .child(
                        scroll_safe_disabled(
                            Button::new("Refresh Code")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Small)
                                .icon(&icons::raw::REFRESH_CW)
                                .press_on_return(true)
                                .on_press(|s: &mut AppState, tx: &mut Tx| {
                                    s.start_onboarding_join(tx);
                                }),
                            ob.join_request_pending,
                            ButtonVariant::GhostMuted,
                            k,
                        )
                        .build(k)
                        .key("onboarding/join-refresh-btn"),
                    ),
            );
        content = content.child(qr_card.build(k, ext));
    } else {
        content = content.child(
            field_card("onboarding/join-loading-card")
                .well()
                .gap(8.0)
                .child(
                    text(if ob.join_request_pending {
                        "Generating zero-secret device approval QR code..."
                    } else {
                        "Request a device approval code to link this device."
                    })
                    .key("onboarding/join-loading-text")
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new("Generate Approval QR Code")
                            .variant(ButtonVariant::Contrast)
                            .icon(&icons::raw::QR_CODE)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                s.start_onboarding_join(tx);
                            }),
                        ob.join_request_pending,
                        ButtonVariant::Contrast,
                        k,
                    )
                    .build(k)
                    .key("onboarding/join-start-btn"),
                )
                .build(k, ext),
        );
    }

    let back_btn = Button::new("Back")
        .variant(ButtonVariant::GhostMuted)
        .control_size(if compact {
            ControlSize::Large
        } else {
            ControlSize::Regular
        })
        .icon(&icons::raw::CHEVRON_LEFT)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.onboarding_go_back(tx))
        .build(k)
        .key("onboarding/join-back-btn");

    let wait_hint = text("Waiting for approval on existing device...")
        .key("onboarding/join-wait-hint")
        .font(k.ty.text_xsmall)
        .color(k.c.text_faint)
        .truncate()
        .shrink()
        .min_w(0.0);

    let footer = if compact {
        col()
            .key("onboarding/join-footer")
            .w_full()
            .pt(4.0)
            .items_center()
            .gap(8.0)
            .child(wait_hint.align(Align::Center))
            .child(back_btn.w_full())
    } else {
        row()
            .key("onboarding/join-footer")
            .w_full()
            .pt(4.0)
            .items_center()
            .justify_between()
            .gap(8.0)
            .child(back_btn)
            .child(wait_hint)
    };

    content.child(footer)
}

#[allow(clippy::too_many_arguments)]
fn option_card(
    key: &'static str,
    title: &'static str,
    description: &'static str,
    glyph: &'static rune::Icon,
    border: rune::Color,
    k: &Kit,
    ext: &CipharxExt,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let icon_wrap_key = format!("{key}/icon-wrap");
    let icon_key = format!("{key}/icon");
    let copy_key = format!("{key}/copy");
    let title_key = format!("{key}/title");
    let desc_key = format!("{key}/desc");
    let chev_key = format!("{key}/chevron");

    row()
        .key(key)
        .role("button")
        .label(format!("{title}. {description}"))
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(14.0)
        .py(14.0)
        .gap(12.0)
        .items_center()
        .radius(10.0)
        .fill(k.c.bg_base)
        .hover_fill(k.c.layer_02)
        .press_fill(k.c.pressed)
        .border(1.0, border)
        .on_press(on_press)
        .child(
            el().key(icon_wrap_key)
                .size(38.0, 38.0)
                .min_w(38.0)
                .min_h(38.0)
                .center()
                .radius(9.0)
                .fill(ext.primary_soft)
                .a11y_hidden()
                .child(icon(glyph, 18.0).key(icon_key).color(k.c.icon_accent)),
        )
        .child(
            col()
                .key(copy_key)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(title)
                        .key(title_key)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(description)
                        .key(desc_key)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            icon(&icons::raw::CHEVRON_RIGHT, 16.0)
                .key(chev_key)
                .color(k.c.icon_faint)
                .a11y_hidden(),
        )
}
