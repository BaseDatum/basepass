// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Onboarding Step 1 (Welcome), Step 2 (Create or Join), and Step 2b (Join from another device).

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_store::invite_transfer::LinkState;
use arxiph_theme::{ArxiphExt, Kit, brand, icons};
use rune::{Align, El, LiveRegion, Tx, col, el, icon, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Progress, TextInput};

use crate::invite_scan_state::{PhoneScanPhase, PhoneScanView};
use crate::onboarding_state::{OnboardingState, OnboardingStep};
use crate::state::AppState;
use crate::views::components::{self, PillTone, field_card, scroll_safe_disabled};
use crate::views::totp_well;

use super::{STEP_TITLE_STYLE, WELCOME_WORDMARK_STYLE, control_height};

/// Step 1: Welcome hero — eclipse mark, two-tone Arxiph wordmark, one sentence, one primary CTA.
pub(super) fn welcome_step(k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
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
pub(super) fn choose_step(k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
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
        "Scan the invite your other device shows, compare four words on both screens, and you are in.",
        &icons::raw::QR_CODE,
        border,
        k,
        ext,
        |s: &mut AppState, tx: &mut Tx| {
            s.enter_onboarding_join(tx);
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
                    text("Start fresh on this device, or link an existing Arxiph vault.")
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

/// Step 2b: Join from another device inside the guided frame.
///
/// Primary path (phone): **Scan invite** opens the native camera on the animated invite QR the
/// other device shows under Settings -> Sync & Devices -> Create Device Invite; both screens then
/// show the same 4 words and the owner confirms on the other device. Fallback (every platform):
/// **Paste invite code**. Secondary: **Show this phone's code** for device-approval recovery.
pub(super) fn join_step(ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    let scan = &ob.scan;
    let device_word = if compact { "phone" } else { "device" };
    let subtitle = match &scan.phase {
        PhoneScanPhase::Scanning => {
            "Hold the camera on the moving QR code until every frame is collected.".to_owned()
        }
        PhoneScanPhase::AwaitingConfirmation(_) => {
            "Check that your other device shows the same four words, then confirm there.".to_owned()
        }
        PhoneScanPhase::ConfirmCode(_) => {
            "Check that your other device shows the same 6-digit code, then confirm there."
                .to_owned()
        }
        PhoneScanPhase::Joining | PhoneScanPhase::Joined => {
            "Linking this device to your account...".to_owned()
        }
        _ if scan.show_device_code => format!(
            "On your unlocked device open Settings -> Security -> Recovery Center -> Approve New Device and paste this {device_word}'s request code."
        ),
        _ => "On your other device open Settings -> Sync & Devices -> Create Device Invite. Your account's Recovery Kit stays the same; no second kit is created.".to_owned(),
    };

    let content = col().key("onboarding/step-join").w_full().gap(14.0).child(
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
                text(subtitle)
                    .key("onboarding/join-subtitle")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            ),
    );

    let body = match &scan.phase {
        PhoneScanPhase::Scanning => scan_progress_section(scan, k, ext),
        PhoneScanPhase::AwaitingConfirmation(words) => sas_section(words, k, ext, compact),
        PhoneScanPhase::ConfirmCode(code) => code_section(code, k, ext, compact),
        PhoneScanPhase::Joining | PhoneScanPhase::Joined => joining_section(scan, k, ext),
        PhoneScanPhase::Idle | PhoneScanPhase::Failed(_) if scan.show_device_code => {
            device_code_section(ob, k, ext, compact)
        }
        PhoneScanPhase::Idle | PhoneScanPhase::Failed(_) => {
            chooser_section(ob, k, ext, compact, device_word)
        }
    };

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

    let footer = if compact {
        col()
            .key("onboarding/join-footer")
            .w_full()
            .pt(4.0)
            .items_center()
            .gap(8.0)
            .child(back_btn.w_full())
    } else {
        row()
            .key("onboarding/join-footer")
            .w_full()
            .pt(4.0)
            .items_center()
            .justify_start()
            .gap(8.0)
            .child(back_btn)
    };

    content.child(body).child(footer)
}

/// Large primary / secondary action button sized for touch on phones.
fn join_action(
    label: &'static str,
    glyph: &'static rune::Icon,
    variant: ButtonVariant,
    compact: bool,
    k: &Kit,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    Button::new(label)
        .variant(variant)
        .control_size(if compact {
            ControlSize::Large
        } else {
            ControlSize::Regular
        })
        .icon(glyph)
        .press_on_return(true)
        .on_press(on_press)
        .build(k)
        .w_full()
}

fn chooser_section(
    ob: &OnboardingState,
    k: &Kit,
    ext: &ArxiphExt,
    compact: bool,
    device_word: &'static str,
) -> El {
    let scan = &ob.scan;
    let mut section = col().key("onboarding/join-chooser").w_full().gap(12.0);

    if let PhoneScanPhase::Failed(message) = &scan.phase {
        section = section.child(
            Callout::danger()
                .title("Couldn't join")
                .description(message.clone())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("onboarding/join-failed")
                .w_full()
                .clip_x(),
        );
    }

    if scan.camera_available {
        section = section.child(
            join_action(
                if matches!(scan.phase, PhoneScanPhase::Failed(_)) {
                    "Scan Again"
                } else {
                    "Scan Invite"
                },
                &icons::raw::CAMERA,
                ButtonVariant::Contrast,
                compact,
                k,
                |s: &mut AppState, tx: &mut Tx| s.start_invite_scan(tx),
            )
            .key("onboarding/join-scan-btn"),
        );
    }

    let input_h = control_height(k, compact);
    let paste_input = TextInput::new(&scan.paste_edit)
        .height(input_h)
        .placeholder("Paste invite code")
        .label("Invite code")
        .width(None)
        .secure()
        .on_edit_opt(|s: &mut AppState| s.onboarding_mut().map(|o| &mut o.scan.paste_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(o) = s.onboarding_mut() {
                o.error_message = None;
            }
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| s.submit_pasted_invite(tx))
        .build(k)
        .key("onboarding/join-paste-input")
        .fill(ext.surface_muted)
        .border(1.0, ext.border_control)
        .radius(10.0)
        .grow(1.0)
        .min_w(0.0);

    let paste_btn = Button::new("Paste")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::CLIPBOARD)
        .press_on_return(true)
        .on_press(|_s: &mut AppState, tx: &mut Tx| {
            tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                let pasted = content.text().trim().to_owned();
                if pasted.is_empty() {
                    tx.announce("The clipboard is empty", LiveRegion::Assertive);
                    return;
                }
                if let Some(o) = s.onboarding_mut() {
                    o.scan.paste_edit.replace_text(pasted);
                    o.error_message = None;
                }
                tx.announce("Invite code pasted", LiveRegion::Polite);
            });
        })
        .build(k)
        .key("onboarding/join-paste-btn")
        .h(input_h)
        .radius(10.0);

    let has_text = !scan.paste_edit.text.trim().is_empty();
    let join_btn = scroll_safe_disabled(
        Button::new("Join with Code")
            .variant(if scan.camera_available {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Contrast
            })
            .control_size(if compact {
                ControlSize::Large
            } else {
                ControlSize::Regular
            })
            .icon(&icons::raw::LINK)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_pasted_invite(tx)),
        !has_text,
        if scan.camera_available {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Contrast
        },
        k,
    )
    .build(k)
    .key("onboarding/join-paste-submit")
    .w_full();

    let paste_card = field_card("onboarding/join-paste-card")
        .well()
        .gap(8.0)
        .child(
            text(if scan.camera_available {
                "No camera handy? Use Copy Invite on your other device and paste it here."
            } else {
                "Use Copy Invite on your other device and paste the code here."
            })
            .key("onboarding/join-paste-hint")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        )
        .child(
            row()
                .key("onboarding/join-paste-row")
                .w_full()
                .items_center()
                .gap(8.0)
                .child(paste_input)
                .child(paste_btn),
        )
        .child(join_btn)
        .build(k, ext);

    section = section.child(paste_card).child(
        join_action(
            if device_word == "phone" {
                "Show This Phone's Code"
            } else {
                "Show This Device's Code"
            },
            &icons::raw::QR_CODE,
            ButtonVariant::GhostMuted,
            compact,
            k,
            |s: &mut AppState, tx: &mut Tx| s.start_onboarding_join(tx),
        )
        .key("onboarding/join-show-code-btn"),
    );
    section
}

fn progress_bar(key: &'static str, recovered: usize, total: usize, k: &Kit) -> El {
    #[allow(clippy::cast_precision_loss)]
    let frac = if total == 0 {
        0.0
    } else {
        (recovered as f32 / total as f32).clamp(0.0, 1.0)
    };
    Progress::new(Some(frac))
        .height(8.0)
        .color(k.c.bg_accent)
        .track_color(k.c.layer_03)
        .build(k)
        .key(key)
        .w_full()
}

fn scan_progress_section(scan: &PhoneScanView, k: &Kit, ext: &ArxiphExt) -> El {
    let (count, label) = if scan.total == 0 {
        (
            "Looking for the invite QR...".to_owned(),
            "Point the camera at the moving QR code".to_owned(),
        )
    } else {
        (
            format!("{} of {} frames", scan.recovered, scan.total),
            format!(
                "Received {} of {} invite frames",
                scan.recovered, scan.total
            ),
        )
    };
    let link_text = match &scan.link {
        LinkState::Idle | LinkState::Connecting => "Connecting to your other device...".to_owned(),
        LinkState::Connected => "Connected. Your other device shows the same progress.".to_owned(),
        LinkState::Unavailable(msg) => msg.clone(),
    };
    let link_color = match &scan.link {
        LinkState::Connected => k.c.success.fg,
        LinkState::Unavailable(_) => k.c.warning.fg,
        _ => k.c.text_muted,
    };
    field_card("onboarding/join-scan-card")
        .well()
        .gap(10.0)
        .child(
            row()
                .key("onboarding/join-scan-head")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text("RECEIVING INVITE")
                        .key("onboarding/join-scan-label")
                        .font(ext.section_label)
                        .color(k.c.text_faint)
                        .nowrap(),
                )
                .child(
                    text(count)
                        .key("onboarding/join-scan-count")
                        .font(ext.secret_mono)
                        .color(k.c.text_strong)
                        .nowrap(),
                ),
        )
        .child(
            progress_bar(
                "onboarding/join-scan-progress",
                scan.recovered,
                scan.total,
                k,
            )
            .label(label),
        )
        .child(
            row()
                .key("onboarding/join-link-row")
                .w_full()
                .items_center()
                .gap(8.0)
                .child(
                    icon(&icons::raw::SMARTPHONE, 16.0)
                        .key("onboarding/join-link-icon")
                        .color(link_color)
                        .a11y_hidden(),
                )
                .child(
                    text(link_text)
                        .key("onboarding/join-link-text")
                        .role("status")
                        .font(k.ty.small)
                        .color(link_color)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        )
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Large)
                .icon(&icons::raw::X)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.cancel_invite_scan(tx))
                .build(k)
                .key("onboarding/join-scan-cancel")
                .w_full(),
        )
        .build(k, ext)
}

fn sas_chips(words: &[String; 4], k: &Kit, ext: &ArxiphExt) -> El {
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
                .px(10.0)
                .py(6.0)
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
}

fn sas_section(words: &[String; 4], k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    field_card("onboarding/join-sas-card")
        .well()
        .gap(12.0)
        .child(
            text("4-WORD VERIFICATION CODE (SAS)")
                .key("onboarding/join-sas-label")
                .font(ext.section_label)
                .color(k.c.text_faint)
                .nowrap(),
        )
        .child(sas_chips(words, k, ext))
        .child(
            text("Invite received and verified. If your other device shows these exact words, press Words Match there to finish. If they differ, cancel.")
                .key("onboarding/join-sas-hint")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .control_size(if compact {
                    ControlSize::Large
                } else {
                    ControlSize::Regular
                })
                .icon(&icons::raw::X)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.cancel_invite_scan(tx))
                .build(k)
                .key("onboarding/join-sas-cancel")
                .w_full(),
        )
        .build(k, ext)
}

fn code_section(code: &str, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    field_card("onboarding/join-code-card")
        .well()
        .gap(12.0)
        .child(
            text("WI-FI PAIRING CODE")
                .key("onboarding/join-code-label")
                .font(ext.section_label)
                .color(k.c.text_faint)
                .nowrap(),
        )
        .child(crate::views::sync_scan::confirmation_code_text(
            "onboarding/join-code",
            code,
            k,
            ext,
        ))
        .child(
            text("If your other device shows this same code, confirm there to finish. This device then joins your account and starts syncing. If the codes differ, cancel.")
                .key("onboarding/join-code-hint")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .control_size(if compact {
                    ControlSize::Large
                } else {
                    ControlSize::Regular
                })
                .icon(&icons::raw::X)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.cancel_invite_scan(tx))
                .build(k)
                .key("onboarding/join-code-cancel")
                .w_full(),
        )
        .build(k, ext)
}

fn joining_section(scan: &PhoneScanView, k: &Kit, ext: &ArxiphExt) -> El {
    let joined = scan.phase == PhoneScanPhase::Joined;
    field_card("onboarding/join-joining-card")
        .well()
        .gap(8.0)
        .child(components::status_pill(
            "onboarding/join-joining-pill",
            if joined {
                "Joined your account"
            } else {
                "Joining your account..."
            },
            Some(if joined {
                &icons::raw::CIRCLE_CHECK
            } else {
                &icons::raw::REFRESH_CW
            }),
            if joined {
                PillTone::Success
            } else {
                PillTone::Accent
            },
            k,
            ext,
        ))
        .build(k, ext)
}

/// Secondary path: this device's zero-secret approval QR (device-approval recovery).
fn device_code_section(ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    let qr_size = if compact { 164.0 } else { 196.0 };
    let mut section = col().key("onboarding/join-device-code").w_full().gap(12.0);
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
        section = section.child(qr_card.build(k, ext));
    } else {
        section = section.child(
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

    section.child(
        join_action(
            "Scan or Paste an Invite Instead",
            &icons::raw::CHEVRON_LEFT,
            ButtonVariant::GhostMuted,
            compact,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                if let Some(worker) = &s.worker {
                    let _ = worker.send(crate::worker::WorkerCommand::CancelQrRecoveryRequest);
                }
                if let Some(ob) = s.onboarding_mut() {
                    ob.scan.show_device_code = false;
                    ob.qr_request_uri = None;
                    ob.qr_sas_words = None;
                    ob.join_request_pending = false;
                }
                tx.announce("Join options", LiveRegion::Polite);
            },
        )
        .key("onboarding/join-hide-code-btn"),
    )
}

#[allow(clippy::too_many_arguments)]
fn option_card(
    key: &'static str,
    title: &'static str,
    description: &'static str,
    glyph: &'static rune::Icon,
    border: rune::Color,
    k: &Kit,
    ext: &ArxiphExt,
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
