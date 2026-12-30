// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Account Recovery Center panel (`views/recovery_center.rs`, Seam `W10-S5` / `G14`).
//!
//! Surfaces Private Base's real recovery health (`RecoveryStatus`), Recovery Kit preparation &
//! replacement, portable `.privatebase-backup` export via `Tx::save_file`, enrolled recovery
//! factors (`RecoveryFactorInfo`), enrolled devices with 72-hour delayed removal & objection
//! (`RecoveryDevice` / `PendingRemoval`), and QR approval for new devices (`ApproveQrRecoveryRequest`
//! + `ConfirmQrRecoveryApproval`).

use cipharx_crypto::secret::secret_string;
use cipharx_theme::{CipharxExt, Kit, icons};
use privatebase::sync_engine::FactorKind;
use privatebase::{PlatformKeyState, RecoveryLevel};
use rune::{El, FileDialogOptions, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Divider};

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{
    PillTone, field_card, field_row, scroll_safe_disabled, status_pill,
};
use crate::views::lock_screen::PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING;
use crate::worker::WorkerCommand;

/// Render the Private Base Recovery Center panel embedded inside `Settings -> Security`
/// (`§4.5` frozen entry-point signature).
#[must_use]
pub fn panel_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
    _layer: &mut Vec<El>,
) -> El {
    let has_worker = state.worker.is_some();

    // 1. Recovery health summary card (`privatebase::RecoveryStatus`)
    let health_card = build_health_card(unlocked, has_worker, compact, k, ext);

    // 2. Recovery Kit & Portable Backup actions card
    let kit_and_backup_card = build_kit_and_backup_card(unlocked, has_worker, k, ext);

    // 3. Enrolled recovery factors (`unlocked.recovery_factors`)
    let factors_card = build_factors_card(unlocked, k, ext);

    // 4. Enrolled devices & 72h delayed removal / objection (`unlocked.recovery_devices`)
    let devices_card = build_devices_card(unlocked, has_worker, k, ext);

    // 5. Approve New Device (QR Recovery)
    let qr_approve_card = build_qr_approval_card(unlocked, has_worker, k, ext);

    col()
        .key("recovery-center/root")
        .w_full()
        .gap(12.0)
        .child(health_card)
        .child(kit_and_backup_card)
        .child(factors_card)
        .child(devices_card)
        .child(qr_approve_card)
}

fn build_health_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let mut card = field_card("recovery-center/health-card")
        .title("Account Recovery Health")
        .gap(10.0);

    let refresh_btn = scroll_safe_disabled(
        Button::new("Refresh")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::REFRESH_CW)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| {
                if let Some(worker) = &s.worker {
                    let _ = worker.send(WorkerCommand::RefreshRecoveryCenter);
                    tx.announce("Refreshing recovery center status", LiveRegion::Polite);
                }
            }),
        !has_worker,
        ButtonVariant::Outline,
        k,
    )
    .build(k)
    .key("recovery-center/refresh-btn");

    if let Some(status) = &unlocked.recovery_status {
        let (level_label, level_icon, level_tone) = match status.level {
            RecoveryLevel::Strong => ("Strong", &icons::raw::SHIELD_CHECK, PillTone::Success),
            RecoveryLevel::Recoverable => ("Recoverable", &icons::raw::SHIELD, PillTone::Warning),
            RecoveryLevel::AtRisk => ("At Risk", &icons::raw::SHIELD_ALERT, PillTone::Danger),
        };

        let guidance = if status.next_step_text.trim().is_empty() {
            status.next_step.text()
        } else {
            status.next_step_text.as_str()
        };

        let platform_key_label = match status.platform_key {
            PlatformKeyState::Enrolled => "Enrolled (E2EE)",
            PlatformKeyState::NotEnrolled => "Not enrolled",
            PlatformKeyState::NotSupported => "Not supported on this OS",
            PlatformKeyState::NotEndToEndEncrypted => "Skipped (OS backup not E2EE)",
            PlatformKeyState::Unavailable => "Temporarily unavailable",
        };

        let header = row()
            .key("recovery-center/health-header")
            .w_full()
            .items_center()
            .justify_between()
            .gap(8.0)
            .flex_wrap()
            .child(
                row()
                    .key("recovery-center/health-badges")
                    .items_center()
                    .gap(6.0)
                    .flex_wrap()
                    .child(status_pill(
                        "recovery-center/level-pill",
                        level_label,
                        Some(level_icon),
                        level_tone,
                        k,
                        ext,
                    ))
                    .child(status_pill(
                        "recovery-center/kit-pill",
                        if status.kit_saved {
                            "Kit confirmed"
                        } else {
                            "Kit unconfirmed"
                        },
                        Some(if status.kit_saved {
                            &icons::raw::CIRCLE_CHECK
                        } else {
                            &icons::raw::TRIANGLE_ALERT
                        }),
                        if status.kit_saved {
                            PillTone::Success
                        } else {
                            PillTone::Warning
                        },
                        k,
                        ext,
                    )),
            )
            .child(refresh_btn);

        let summary_text = format!(
            "{} full factor{} · {} other active device{}{}",
            status.full_factor_count,
            if status.full_factor_count == 1 {
                ""
            } else {
                "s"
            },
            status.other_active_devices,
            if status.other_active_devices == 1 {
                ""
            } else {
                "s"
            },
            if status.virtual_device_copy {
                " · Virtual Device copy active"
            } else {
                ""
            }
        );

        card = card
            .child(header)
            .child(
                text(guidance)
                    .key("recovery-center/next-step")
                    .font(k.ty.ui_compact)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            )
            .child(
                field_row(
                    "recovery-center/factors-summary",
                    "Coverage",
                    text(summary_text)
                        .font(ext.ui_tabular)
                        .color(k.c.text_muted)
                        .wrap(),
                )
                .stacked(compact)
                .build(k),
            )
            .child(
                field_row(
                    "recovery-center/platform-key",
                    "Platform key",
                    text(platform_key_label)
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap(),
                )
                .stacked(compact)
                .build(k),
            );

        if status.legacy_account {
            card = card.child(
                Callout::warning()
                    .title("Pre-release Legacy Account")
                    .description("This account lacks a registered Recovery Kit. Keep a second device signed in or migrate your vault.")
                    .build(k)
                    .key("recovery-center/legacy-callout"),
            );
        }
        if !status.pending_removals.is_empty() {
            card = card.child(
                Callout::warning()
                    .title("Pending Device Removal")
                    .description(format!(
                        "{} device removal request{} in 72-hour waiting period. Review and object below if unauthorized.",
                        status.pending_removals.len(),
                        if status.pending_removals.len() == 1 { "" } else { "s" }
                    ))
                    .role("alert")
                    .build(k)
                    .key("recovery-center/pending-removals-callout"),
            );
        }
    } else {
        card = card.child(
            row()
                .key("recovery-center/health-empty-row")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text("Load signed membership and Recovery Kit status from Private Base.")
                        .key("recovery-center/health-empty-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(refresh_btn),
        );
    }

    card.build(k, ext)
}

fn build_kit_and_backup_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let kit_saved = unlocked
        .recovery_status
        .as_ref()
        .is_some_and(|s| s.kit_saved);

    let actions = row()
        .key("recovery-center/kit-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            scroll_safe_disabled(
                Button::new(if kit_saved {
                    "View / Confirm Kit"
                } else {
                    "Prepare Recovery Kit"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::KEY_ROUND)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(worker) = &s.worker {
                        let _ = worker.send(WorkerCommand::PrepareRecoveryKit);
                        tx.announce("Preparing Private Base Recovery Kit", LiveRegion::Polite);
                    }
                }),
                !has_worker,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("recovery-center/prepare-kit-btn"),
        )
        .child(
            scroll_safe_disabled(
                Button::new("Replace Kit (from Clipboard)")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::REFRESH_CW)
                    .help("Copy your current 24-word Recovery Kit phrase first, then press to rotate it.")
                    .press_on_return(true)
                    .on_press(|_s: &mut AppState, tx: &mut Tx| {
                        tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                            let raw = content.text().trim().to_owned();
                            if raw.split_whitespace().count() < 12 {
                                tx.announce(
                                    "Copy your current 24-word Recovery Kit phrase to the clipboard first",
                                    LiveRegion::Assertive,
                                );
                                return;
                            }
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::ReplaceRecoveryKit {
                                    current_kit_words: secret_string(raw),
                                });
                                tx.announce(
                                    "Rotating Private Base Recovery Kit",
                                    LiveRegion::Polite,
                                );
                            }
                        });
                    }),
                !has_worker,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("recovery-center/replace-kit-btn"),
        )
        .child(
            scroll_safe_disabled(
                Button::new("Export .privatebase-backup")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::DOWNLOAD)
                    .press_on_return(true)
                    .on_press(|_s: &mut AppState, tx: &mut Tx| {
                        let mut opts = FileDialogOptions::new()
                            .add_to_recent(false)
                            .filter("Private Base Backup", &["privatebase-backup"]);
                        opts.title = "Export Encrypted Private Base Backup".into();
                        opts.file_name = Some("cipharx-vault.privatebase-backup".into());
                        tx.save_file(opts, |s: &mut AppState, res, tx: &mut Tx| match res {
                            Ok(Some(dest_path)) => {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::ExportRecoveryBackup {
                                        dest_path,
                                    });
                                    tx.announce(
                                        "Exporting encrypted portable backup",
                                        LiveRegion::Polite,
                                    );
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tx.announce(
                                    format!("Backup save cancelled: {err}"),
                                    LiveRegion::Assertive,
                                );
                            }
                        });
                    }),
                !has_worker,
                ButtonVariant::Contrast,
                k,
            )
            .build(k)
            .key("recovery-center/export-backup-btn"),
        );

    field_card("recovery-center/kit-backup-card")
        .title("Recovery Kit & Portable Backup")
        .gap(10.0)
        .child(
            text("Your 24-word BIP-39 Recovery Kit and signed .privatebase-backup files stay 100% client-side; Private Base never holds an escrow copy of your keys.")
                .key("recovery-center/kit-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(actions)
        .child(
            Callout::info()
                .title("Backup Format v1 Note")
                .description(PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING)
                .build(k)
                .key("recovery-center/backup-v1-info"),
        )
        .build(k, ext)
}

fn build_factors_card(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let mut card = field_card("recovery-center/factors-card")
        .title("Enrolled Recovery Factors")
        .gap(8.0);

    if unlocked.recovery_factors.is_empty() {
        card = card.child(
            text("No recovery factors loaded yet. Press Refresh above to query Private Base.")
                .key("recovery-center/factors-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    } else {
        for (idx, factor) in unlocked.recovery_factors.iter().enumerate() {
            if idx > 0 {
                card = card.child(
                    Divider::horizontal()
                        .build(k)
                        .key(format!("recovery-center/factor-div/{idx}")),
                );
            }
            let (kind_title, detail) = match &factor.kind {
                FactorKind::RecoveryPhrase => (
                    "24-Word Recovery Kit".to_owned(),
                    "Offline BIP-39 mnemonic & printable PDF".to_owned(),
                ),
                FactorKind::PasskeyPrf { rp_id, .. } => {
                    ("Passkey PRF".to_owned(), format!("RP: {rp_id}"))
                }
                FactorKind::Fido2HmacSecret { rp_id, .. } => {
                    ("FIDO2 Security Key".to_owned(), format!("RP: {rp_id}"))
                }
                FactorKind::PlatformKey { platform } => (
                    format!("Platform Key ({platform:?})"),
                    "Restore-only end-to-end encrypted OS key".to_owned(),
                ),
            };

            card = card.child(
                row()
                    .key(format!("recovery-center/factor/{idx}"))
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        col()
                            .key(format!("recovery-center/factor-copy/{idx}"))
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(kind_title)
                                    .key(format!("recovery-center/factor-name/{idx}"))
                                    .font(k.ty.ui_compact)
                                    .color(k.c.text_strong)
                                    .truncate(),
                            )
                            .child(
                                text(detail)
                                    .key(format!("recovery-center/factor-detail/{idx}"))
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_faint)
                                    .truncate(),
                            ),
                    )
                    .child(
                        row()
                            .key(format!("recovery-center/factor-badges/{idx}"))
                            .gap(6.0)
                            .items_center()
                            .child(status_pill(
                                format!("recovery-center/factor-rank/{idx}"),
                                if factor.full_authority {
                                    "Full Authority"
                                } else {
                                    "Restore Only"
                                },
                                None,
                                if factor.full_authority {
                                    PillTone::Accent
                                } else {
                                    PillTone::Muted
                                },
                                k,
                                ext,
                            ))
                            .child(status_pill(
                                format!("recovery-center/factor-state/{idx}"),
                                if factor.kit_confirmed {
                                    "Confirmed"
                                } else if factor.available_here {
                                    "Available"
                                } else {
                                    "Enrolled"
                                },
                                None,
                                if factor.kit_confirmed {
                                    PillTone::Success
                                } else {
                                    PillTone::Muted
                                },
                                k,
                                ext,
                            )),
                    ),
            );
        }
    }

    card.build(k, ext)
}

fn build_devices_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let mut card = field_card("recovery-center/devices-card")
        .title("Enrolled Account Devices")
        .gap(8.0);

    if unlocked.recovery_devices.is_empty() {
        card = card.child(
            text("No devices loaded yet. Press Refresh above to list enrolled devices.")
                .key("recovery-center/devices-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    } else {
        for (idx, dev) in unlocked.recovery_devices.iter().enumerate() {
            if idx > 0 {
                card = card.child(
                    Divider::horizontal()
                        .build(k)
                        .key(format!("recovery-center/dev-div/{idx}")),
                );
            }
            let full_hex = dev.device_id.to_string();
            let short_hex: String = full_hex.chars().take(16).collect();
            let mut badges = row()
                .key(format!("recovery-center/dev-badges/{idx}"))
                .gap(6.0)
                .items_center()
                .flex_wrap();

            if dev.is_this_device {
                badges = badges.child(status_pill(
                    format!("recovery-center/dev-this/{idx}"),
                    "This device",
                    Some(&icons::raw::MONITOR),
                    PillTone::Accent,
                    k,
                    ext,
                ));
            }
            badges = badges.child(status_pill(
                format!("recovery-center/dev-active/{idx}"),
                if dev.active { "Active" } else { "Revoked" },
                None,
                if dev.active {
                    PillTone::Success
                } else {
                    PillTone::Muted
                },
                k,
                ext,
            ));

            let action_el = if let Some(pending) = &dev.pending_removal {
                let req_hex = encode_hex(&pending.request_id);
                if pending.objected {
                    status_pill(
                        format!("recovery-center/dev-objected/{idx}"),
                        "Removal Objected",
                        Some(&icons::raw::SHIELD_CHECK),
                        PillTone::Success,
                        k,
                        ext,
                    )
                } else {
                    scroll_safe_disabled(
                        Button::new("Object to Removal")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .press_on_return(true)
                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::ObjectToDeviceRemoval {
                                        request_id_hex: req_hex.clone(),
                                    });
                                    tx.announce(
                                        "Submitted objection to pending device removal",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Danger,
                        k,
                    )
                    .build(k)
                    .key(format!("recovery-center/dev-object-btn/{idx}"))
                }
            } else if !dev.is_this_device && dev.active {
                let remove_hex = full_hex.clone();
                scroll_safe_disabled(
                    Button::new("Remove (72h)")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::RemoveRecoveryDevice {
                                    device_id_hex: remove_hex.clone(),
                                    authorizing_kit: None,
                                });
                                tx.announce(
                                    "Scheduled 72-hour delayed device removal",
                                    LiveRegion::Polite,
                                );
                            }
                        }),
                    !has_worker,
                    ButtonVariant::Outline,
                    k,
                )
                .build(k)
                .key(format!("recovery-center/dev-remove-btn/{idx}"))
            } else {
                text("")
                    .key(format!("recovery-center/dev-noop/{idx}"))
                    .a11y_hidden()
            };

            card = card.child(
                row()
                    .key(format!("recovery-center/dev-row/{idx}"))
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        col()
                            .key(format!("recovery-center/dev-info/{idx}"))
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(4.0)
                            .child(
                                text(format!("Device {short_hex}…"))
                                    .key(format!("recovery-center/dev-id/{idx}"))
                                    .font(ext.secret_mono)
                                    .color(k.c.text_strong)
                                    .truncate(),
                            )
                            .child(badges),
                    )
                    .child(action_el),
            );
        }
    }

    card.build(k, ext)
}

fn build_qr_approval_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let has_pending_sas = unlocked.pending_qr_approval.is_some();
    let mut card = field_card("recovery-center/qr-approve-card")
        .title("Approve New Device (QR Recovery)")
        .gap(10.0)
        .child(
            text("Copy the privatebase-recover://v1/... request code shown on your new device, then press Inspect to verify the 4-word SAS code before granting access.")
                .key("recovery-center/qr-approve-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if let Some((_req_code, sas_words)) = &unlocked.pending_qr_approval {
        card = card.child(
            col()
                .key("recovery-center/qr-sas-box")
                .w_full()
                .gap(4.0)
                .px(12.0)
                .py(10.0)
                .radius(k.radius.md)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_strong)
                .child(
                    text("VERIFY 4-WORD SAS MATCH ON NEW DEVICE")
                        .key("recovery-center/qr-sas-label")
                        .font(ext.section_label)
                        .color(k.c.text_faint),
                )
                .child(
                    text(sas_words.join(" · "))
                        .key("recovery-center/qr-sas-words")
                        .font(ext.generator_mono)
                        .color(k.c.text_accent),
                ),
        );
    }

    card.child(
        row()
            .key("recovery-center/qr-approve-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(
                scroll_safe_disabled(
                    Button::new("Paste Request Code & Inspect")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::QR_CODE)
                        .press_on_return(true)
                        .on_press(|_s: &mut AppState, tx: &mut Tx| {
                            tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                                let code = content.text().trim().to_owned();
                                if code.is_empty() {
                                    tx.announce(
                                        "Copy a privatebase-recover:// request code first",
                                        LiveRegion::Assertive,
                                    );
                                    return;
                                }
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::ApproveQrRecoveryRequest {
                                        request_code: code,
                                    });
                                    tx.announce(
                                        "Inspecting QR device recovery request",
                                        LiveRegion::Polite,
                                    );
                                }
                            });
                        }),
                    !has_worker,
                    ButtonVariant::Outline,
                    k,
                )
                .build(k)
                .key("recovery-center/qr-inspect-btn"),
            )
            .child(
                scroll_safe_disabled(
                    Button::new("Confirm SAS & Approve")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.pending_qr_approval = None;
                            }
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::ConfirmQrRecoveryApproval {
                                    approve: true,
                                });
                                tx.announce("Approved new device recovery", LiveRegion::Polite);
                            }
                        }),
                    !has_worker || !has_pending_sas,
                    ButtonVariant::Contrast,
                    k,
                )
                .build(k)
                .key("recovery-center/qr-confirm-btn"),
            )
            .child(
                scroll_safe_disabled(
                    Button::new("Reject")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::X)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.pending_qr_approval = None;
                            }
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::ConfirmQrRecoveryApproval {
                                    approve: false,
                                });
                                tx.announce("Rejected QR device recovery", LiveRegion::Polite);
                            }
                        }),
                    !has_worker || !has_pending_sas,
                    ButtonVariant::Outline,
                    k,
                )
                .build(k)
                .key("recovery-center/qr-reject-btn"),
            ),
    )
    .build(k, ext)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
