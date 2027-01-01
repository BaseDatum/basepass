// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Receiving side of the Settings > Sync & Devices device-invite QR: **Scan Device Invite**
//! beside **Create Device Invite**, and the scan progress / 4-word SAS / failure well.
//!
//! The button exists only where a native camera scanner is registered (iOS host today); other
//! platforms keep **Join with Clipboard Invite**. A scan first asks where the joined vault goes
//! with the same dialog the clipboard join uses, then hands every camera payload to the same
//! worker scan session (`InviteScanSubmit`) and the same join (`JoinVaultWithInvite` semantics).

use arxiph_store::invite_transfer::LinkState;
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, FileDialogOptions, Tx, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Progress};

use crate::invite_scan_state::{PhoneScanPhase, PhoneScanView};
use crate::state::AppState;
use crate::views::components::{field_card, scroll_safe_disabled};

/// Save dialog choosing the local vault path for an account joined from an invite (shared by
/// **Join with Clipboard Invite** and **Scan Device Invite**).
#[must_use]
pub fn join_vault_path_dialog() -> FileDialogOptions {
    let mut opts = FileDialogOptions::new()
        .add_to_recent(false)
        .filter("Arxiph Vault Database", &["db"]);
    opts.title = "Choose Local Vault Path for Joined Account".into();
    opts.file_name = Some("personal.db".into());
    opts
}

/// **Scan Device Invite**, or `None` when this device has no camera scanner.
#[must_use]
pub fn scan_invite_button(
    camera_available: bool,
    scan: Option<&PhoneScanView>,
    has_worker: bool,
    k: &Kit,
) -> Option<El> {
    scan_button(
        "Scan Device Invite",
        "sync-diag/scan-invite-btn",
        camera_available,
        scan,
        has_worker,
        k,
    )
}

/// **Scan LAN Pairing QR** beside **Show LAN Pairing QR**, or `None` without a camera scanner.
/// Same scanner and worker session as [`scan_invite_button`]: either button takes either code.
#[must_use]
pub fn scan_lan_button(
    camera_available: bool,
    scan: Option<&PhoneScanView>,
    has_worker: bool,
    k: &Kit,
) -> Option<El> {
    scan_button(
        "Scan LAN Pairing QR",
        "sync-diag/lan-scan-btn",
        camera_available,
        scan,
        has_worker,
        k,
    )
}

/// **Join with Clipboard Code** fallback for the LAN card (also accepts device invites).
#[must_use]
pub fn clipboard_join_button(
    label: &'static str,
    key: &'static str,
    has_worker: bool,
    k: &Kit,
) -> El {
    scroll_safe_disabled(
        Button::new(label)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::LINK)
            .press_on_return(true)
            .on_press(|_s: &mut AppState, tx: &mut Tx| {
                tx.read_clipboard(|_s: &mut AppState, content, tx: &mut Tx| {
                    let code = content.text().trim().to_owned();
                    if code.is_empty() {
                        tx.announce(
                            "Copy a device invite or Wi-Fi pairing code first",
                            rune::LiveRegion::Assertive,
                        );
                        return;
                    }
                    tx.save_file(
                        join_vault_path_dialog(),
                        move |s: &mut AppState, res, tx: &mut Tx| {
                            if let Ok(Some(path)) = res {
                                s.join_settings_with_code(path, code, tx);
                            }
                        },
                    );
                });
            }),
        !has_worker,
        ButtonVariant::Outline,
        k,
    )
    .build(k)
    .key(key)
}

fn scan_button(
    label: &'static str,
    key: &'static str,
    camera_available: bool,
    scan: Option<&PhoneScanView>,
    has_worker: bool,
    k: &Kit,
) -> Option<El> {
    if !camera_available {
        return None;
    }
    let busy = scan.is_some_and(|v| !matches!(v.phase, PhoneScanPhase::Failed(_)));
    Some(
        scroll_safe_disabled(
            Button::new(label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::CAMERA)
                .press_on_return(true)
                .on_press(|_s: &mut AppState, tx: &mut Tx| {
                    tx.save_file(
                        join_vault_path_dialog(),
                        |s: &mut AppState, res, tx: &mut Tx| {
                            if let Ok(Some(path)) = res {
                                s.begin_settings_invite_scan(path, tx);
                            }
                        },
                    );
                }),
            !has_worker || busy,
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key(key),
    )
}

/// The 6-digit Wi-Fi pairing confirmation code, large and spaced for comparing across devices.
pub(crate) fn confirmation_code_text(key: &str, code: &str, k: &Kit, ext: &ArxiphExt) -> El {
    let spaced = if code.len() == 6 && code.is_ascii() {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_owned()
    };
    row()
        .key(format!("{key}-wrap"))
        .w_full()
        .justify_center()
        .child(
            text(spaced)
                .key(key.to_owned())
                .role("status")
                .label(format!("Confirmation code {code}"))
                .font(ext.totp_hero)
                .color(k.c.text_accent)
                .selectable(true)
                .nowrap(),
        )
}

/// Row of the four SAS words (shared by the showing and the scanning side).
pub(crate) fn sas_chips(key_prefix: &str, words: &[String; 4], k: &Kit, ext: &ArxiphExt) -> El {
    let mut chips = row()
        .key(format!("{key_prefix}-words"))
        .w_full()
        .justify_center()
        .flex_wrap()
        .gap(8.0);
    for (idx, word) in words.iter().enumerate() {
        chips = chips.child(
            row()
                .key(format!("{key_prefix}-word/{idx}"))
                .px(12.0)
                .py(7.0)
                .radius(k.radius.md)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_strong)
                .child(
                    text(word.clone())
                        .key(format!("{key_prefix}-word-text/{idx}"))
                        .font(ext.generator_mono)
                        .color(k.c.text_accent)
                        .nowrap(),
                ),
        );
    }
    chips
}

fn cancel_button(label: &'static str, k: &Kit) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .icon(&icons::raw::X)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.cancel_settings_invite_scan(tx))
        .build(k)
        .key("sync-diag/scan-cancel-btn")
}

/// Progress / SAS / failure well for an active Settings invite scan.
#[must_use]
pub fn scan_status_well(view: &PhoneScanView, k: &Kit, ext: &ArxiphExt) -> El {
    let mut well = field_card("sync-diag/scan-well").well().gap(10.0);
    let head = |title: String| {
        text(title)
            .key("sync-diag/scan-title")
            .font(k.ty.small_medium)
            .color(k.c.text_strong)
            .wrap()
            .w_full()
    };
    let detail = |body: String| {
        text(body)
            .key("sync-diag/scan-detail")
            .role("status")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
    };
    let actions = |child: El| {
        row()
            .key("sync-diag/scan-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(child)
    };

    match &view.phase {
        PhoneScanPhase::Idle | PhoneScanPhase::Scanning => {
            #[allow(clippy::cast_precision_loss)]
            let frac = (view.total > 0)
                .then(|| (view.recovered as f32 / view.total as f32).clamp(0.0, 1.0));
            let title = if view.total == 0 {
                "Looking for the device invite QR".to_owned()
            } else {
                format!("Receiving invite · {} of {}", view.recovered, view.total)
            };
            let link = match &view.link {
                LinkState::Idle => {
                    "Hold the camera on the QR your other device shows under Create Device Invite."
                        .to_owned()
                }
                LinkState::Connecting => "Connecting to your other device...".to_owned(),
                LinkState::Connected => {
                    "Connected. Your other device shows the same progress.".to_owned()
                }
                LinkState::Unavailable(msg) => msg.clone(),
            };
            well = well
                .child(head(title))
                .child(
                    Progress::new(frac)
                        .height(8.0)
                        .color(k.c.bg_accent)
                        .track_color(k.c.layer_03)
                        .build(k)
                        .key("sync-diag/scan-progress")
                        .label(if view.total == 0 {
                            "Waiting for the first invite frame".to_owned()
                        } else {
                            format!(
                                "Received {} of {} invite frames",
                                view.recovered, view.total
                            )
                        })
                        .w_full(),
                )
                .child(detail(link))
                .child(actions(cancel_button("Cancel Scan", k)));
        }
        PhoneScanPhase::AwaitingConfirmation(words) => {
            well = well
                .child(head("Compare the 4 words".to_owned()))
                .child(sas_chips("sync-diag/scan-sas", words, k, ext))
                .child(detail(
                    "Press Words Match on your other device only if it shows exactly these words."
                        .to_owned(),
                ))
                .child(actions(cancel_button("Cancel Scan", k)));
        }
        PhoneScanPhase::ConfirmCode(code) => {
            well = well
                .child(head("Compare the code".to_owned()))
                .child(confirmation_code_text("sync-diag/scan-code", code, k, ext))
                .child(detail(
                    "Confirm on your other device only if it shows this same code. This device then joins your account and starts syncing."
                        .to_owned(),
                ))
                .child(actions(cancel_button("Cancel", k)));
        }
        PhoneScanPhase::Joining | PhoneScanPhase::Joined => {
            well = well
                .child(head("Joining your account".to_owned()))
                .child(
                    Progress::new(None)
                        .height(8.0)
                        .color(k.c.bg_accent)
                        .track_color(k.c.layer_03)
                        .build(k)
                        .key("sync-diag/scan-progress")
                        .label("Joining your account".to_owned())
                        .w_full(),
                )
                .child(detail(
                    "The invite was approved. This device is linking to the account.".to_owned(),
                ));
        }
        PhoneScanPhase::Failed(message) => {
            well = well
                .child(
                    Callout::danger()
                        .title("Couldn't join")
                        .description(message.clone())
                        .icon(&icons::raw::TRIANGLE_ALERT)
                        .role("alert")
                        .build(k)
                        .key("sync-diag/scan-failed")
                        .w_full(),
                )
                .child(actions(cancel_button("Dismiss", k)));
        }
    }
    well.build(k, ext)
}
