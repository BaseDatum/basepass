// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Account Recovery Center panel (`views/recovery_center.rs`, Seam `W10-S5` / `G14`).
//!
//! Surfaces Private Base's real recovery health (`RecoveryStatus`), Recovery Kit preparation &
//! replacement, portable `.privatebase-backup` export via `Tx::save_file`, enrolled recovery
//! factors (`RecoveryFactorInfo`), enrolled devices with 72-hour delayed removal & objection
//! (`RecoveryDevice` / `PendingRemoval`), and QR approval for new devices (`ApproveQrRecoveryRequest`
//! + `ConfirmQrRecoveryApproval`).

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_theme::{ArxiphExt, Kit, icons};
use privatebase::sync_engine::FactorKind;
use privatebase::{PlatformKeyState, RecoveryLevel};
use rune::{El, FileDialogOptions, GridTrack, LiveRegion, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Field, TextInput,
};
use zeroize::Zeroizing;

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{
    PillTone, field_card, field_row, scroll_safe_disabled, status_pill,
};
use crate::views::lock_screen::PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING;
use crate::views::onboarding::recovery_kit::build_numbered_words_grid;
use crate::views::totp_well;
use crate::worker::WorkerCommand;

/// Render the Private Base Recovery Center panel embedded inside `Settings -> Security`
/// (`§4.5` frozen entry-point signature).
#[must_use]
pub fn panel_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let has_worker = state.worker.is_some();

    // Mount the unlocked Recovery Kit dialog whenever `PrepareRecoveryKit` or `ReplaceRecoveryKit`
    // delivers a `WorkerEvent::RecoveryKitReady` artifact while the vault is unlocked.
    if unlocked.recovery_kit_modal.open
        && let Some(artifact) = &unlocked.recovery_kit_modal.artifact
    {
        mount_unlocked_recovery_kit_modal(unlocked, artifact, compact, k, ext, layer);
    }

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
    ext: &ArxiphExt,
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

/// Label of the view action when this device holds the kit and it is not confirmed yet.
pub const KIT_VIEW_CONFIRM_LABEL: &str = "View / Confirm Kit";
/// Label of the view action when this device holds the kit and it is already confirmed.
pub const KIT_VIEW_LABEL: &str = "View Kit";
/// Shown instead of a view action when the kit is not stored on this device and not confirmed.
pub const KIT_ELSEWHERE_TEXT: &str =
    "Your Recovery Kit is kept on the device that created this account and can be viewed there.";
/// Shown instead of a view action when the kit is confirmed and no longer stored here.
pub const KIT_SAVED_ELSEWHERE_TEXT: &str =
    "Your Recovery Kit is saved. Use the copy you kept; it isn't stored on this device.";

/// What the Recovery Kit card offers, from Private Base's `RecoveryStatus`: the kit can only be
/// shown where its sealed pending copy is (`kit_available_here`); elsewhere `recovery().kit()`
/// fails with `E7508`, so no view action is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitAction {
    /// Status not loaded yet: no kit action until Private Base answers.
    Unknown,
    /// Kit stored here; `confirmed` is `kit_saved`.
    View { confirmed: bool },
    /// Kit not stored here; `saved` is `kit_saved`.
    Elsewhere { saved: bool },
}

impl KitAction {
    /// Derive the action from the engine's recovery status.
    #[must_use]
    pub fn from_status(status: Option<&privatebase::RecoveryStatus>) -> Self {
        match status {
            None => Self::Unknown,
            Some(s) if s.kit_available_here => Self::View {
                confirmed: s.kit_saved,
            },
            Some(s) => Self::Elsewhere { saved: s.kit_saved },
        }
    }
}

fn build_kit_and_backup_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let action = KitAction::from_status(unlocked.recovery_status.as_ref());

    let view_btn = match action {
        KitAction::View { confirmed } => Some(
            scroll_safe_disabled(
                Button::new(if confirmed {
                    KIT_VIEW_LABEL
                } else {
                    KIT_VIEW_CONFIRM_LABEL
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::KEY_ROUND)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(worker) = &s.worker {
                        let _ = worker.send(WorkerCommand::PrepareRecoveryKit);
                        tx.announce("Opening your Recovery Kit", LiveRegion::Polite);
                    }
                }),
                !has_worker,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("recovery-center/view-kit-btn"),
        ),
        KitAction::Unknown | KitAction::Elsewhere { .. } => None,
    };
    let elsewhere_line = match action {
        KitAction::Elsewhere { saved } => Some(
            text(if saved {
                KIT_SAVED_ELSEWHERE_TEXT
            } else {
                KIT_ELSEWHERE_TEXT
            })
            .key("recovery-center/kit-elsewhere")
            .font(k.ty.small)
            .color(k.c.text_base)
            .wrap()
            .w_full(),
        ),
        KitAction::Unknown | KitAction::View { .. } => None,
    };

    let actions = row()
        .key("recovery-center/kit-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .children(view_btn)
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
                        opts.file_name = Some("arxiph-vault.privatebase-backup".into());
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
        .children(elsewhere_line)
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

fn build_factors_card(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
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
    ext: &ArxiphExt,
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
            // Private Base's recovery list carries no name yet: join by id against the
            // account's device names; an unnamed device keeps its short id.
            let label = unlocked.device_label(&full_hex);
            let short_hex: String = full_hex.chars().take(16).collect();
            let primary = label
                .name
                .clone()
                .unwrap_or_else(|| format!("Device {short_hex}…"));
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
                            .child(if label.name.is_some() {
                                text(primary)
                                    .key(format!("recovery-center/dev-name/{idx}"))
                                    .font(k.ty.ui_compact)
                                    .color(k.c.text_strong)
                                    .truncate()
                            } else {
                                text(primary)
                                    .key(format!("recovery-center/dev-id/{idx}"))
                                    .font(ext.secret_mono)
                                    .color(k.c.text_strong)
                                    .truncate()
                            })
                            .children(label.name.is_some().then(|| {
                                text(format!("Device {short_hex}…"))
                                    .key(format!("recovery-center/dev-id/{idx}"))
                                    .font(ext.secret_mono)
                                    .color(k.c.text_muted)
                                    .truncate()
                            }))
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
    ext: &ArxiphExt,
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

/// Mount the unlocked Recovery Kit confirmation modal displaying all 24 BIP-39 words (reusing the
/// onboarding non-selectable grid), Offline QR, Save PDF, and 3-word confirmation.
fn mount_unlocked_recovery_kit_modal(
    unlocked: &ZeroizingVaultState,
    artifact: &arxiph_platform::recovery::RecoveryKitArtifact,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let modal = &unlocked.recovery_kit_modal;
    let positions = artifact.confirmation_positions;
    let pdf_bytes = Zeroizing::new(artifact.pdf_bytes.clone());
    let pdf_empty = pdf_bytes.is_empty();
    let qr_size = if compact { 96.0 } else { 132.0 };
    let qr_el = QrMatrix::encode_secret(&artifact.qr_text, ErrorCorrection::Medium)
        .ok()
        .map(|matrix| {
            totp_well::qr_canvas(&matrix, qr_size, "Private Base Recovery Kit QR code", k)
        });

    let words_grid = build_numbered_words_grid(
        "recovery-center/kit",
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
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if let Some(u) = s.unlocked_mut() {
                            u.recovery_kit_modal.error_message = Some(err.to_string());
                        }
                    }
                });
            }),
        pdf_empty,
        ButtonVariant::Outline,
        k,
    )
    .build(k)
    .key("recovery-center/kit-save-pdf-btn");

    let mut body = col()
        .key("recovery-center/kit-modal/body")
        .w_full()
        .gap(10.0);

    if let Some(err) = &modal.error_message {
        body = body.child(
            Callout::danger()
                .title("Confirmation Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("recovery-center/kit-modal/error"),
        );
    }

    let mut kit_well = field_card("recovery-center/kit-well")
        .well()
        .gap(8.0)
        .child(
            row()
                .key("recovery-center/kit-meta")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .justify_between()
                .items_center()
                .child(
                    text(artifact.fingerprint.clone())
                        .key("recovery-center/kit-fingerprint")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .key("recovery-center/kit-meta-actions")
                        .gap(6.0)
                        .items_center()
                        .child(status_pill(
                            "recovery-center/kit-bip39-badge",
                            "24-Word BIP-39",
                            None,
                            PillTone::Accent,
                            k,
                            ext,
                        ))
                        .child(save_pdf_btn),
                ),
        );

    if compact {
        kit_well = kit_well.child(words_grid);
        if let Some(qr) = qr_el {
            kit_well = kit_well.child(
                row()
                    .key("recovery-center/kit-qr-row")
                    .w_full()
                    .justify_center()
                    .child(qr),
            );
        }
    } else {
        let mut split = row()
            .key("recovery-center/kit-words-qr")
            .w_full()
            .gap(12.0)
            .items_center()
            .child(words_grid.grow(1.0).min_w(0.0));
        if let Some(qr) = qr_el {
            split = split.child(
                col()
                    .key("recovery-center/kit-qr-row")
                    .items_center()
                    .gap(4.0)
                    .child(qr)
                    .child(
                        text("Offline QR")
                            .key("recovery-center/kit-qr-caption")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_faint)
                            .nowrap(),
                    ),
            );
        }
        kit_well = kit_well.child(split);
    }

    body = body.child(kit_well.build(k, ext));

    let confirm_cols = [
        GridTrack::new(0.0, 1.0),
        GridTrack::new(0.0, 1.0),
        GridTrack::new(0.0, 1.0),
    ];
    let mut confirm_inputs = col()
        .key("recovery-center/kit-confirm-row")
        .w_full()
        .grid_columns(&confirm_cols)
        .gap(8.0);
    for (slot_idx, pos) in positions.into_iter().enumerate() {
        let label = format!("Word #{pos}");
        let input = TextInput::new(&modal.confirm_word_edits[slot_idx])
            .label(label.clone())
            .placeholder(format!("Word #{pos}"))
            .width(None)
            .on_edit_opt(move |s: &mut AppState| {
                s.unlocked_mut()
                    .map(|u| &mut u.recovery_kit_modal.confirm_word_edits[slot_idx])
            })
            .on_submit(move |s: &mut AppState, tx: &mut Tx| {
                if slot_idx == 2 {
                    s.submit_unlocked_recovery_kit_confirm(tx);
                } else {
                    tx.focus(
                        format!("recovery-center/kit-confirm-{}", slot_idx + 1),
                        true,
                    );
                }
            })
            .build(k)
            .key(format!("recovery-center/kit-confirm-{slot_idx}"))
            .w_full();
        confirm_inputs = confirm_inputs.child(
            col()
                .key(format!("recovery-center/kit-confirm-field-{slot_idx}"))
                .w_full()
                .min_w(0.0)
                .child(Field::new().label(label).control(input).build(k)),
        );
    }

    body = body
        .child(
            text("Confirm three words from your Recovery Kit to mark it saved:")
                .key("recovery-center/kit-confirm-prompt")
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        )
        .child(confirm_inputs);

    let footer = row()
        .key("recovery-center/kit-modal/footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Close")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.recovery_kit_modal.clear_and_close();
                    }
                })
                .build(k)
                .key("recovery-center/kit-close-btn"),
        )
        .child(
            Button::new("Confirm Recovery Kit")
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.submit_unlocked_recovery_kit_confirm(tx);
                })
                .build(k)
                .key("recovery-center/kit-confirm-btn"),
        );

    Dialog::new("recovery-center/kit-modal", "Your 24-Word Recovery Kit")
        .content_key("recovery-center/kit-modal")
        .description(
            "Write down these 24 words or save the PDF offline, then confirm three words below.",
        )
        .open(true)
        .width(if compact { 366.0 } else { 720.0 })
        .fit()
        .body_padded(true)
        .child(body)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.recovery_kit_modal.clear_and_close();
            }
        })
        .build(k, layer);
}
