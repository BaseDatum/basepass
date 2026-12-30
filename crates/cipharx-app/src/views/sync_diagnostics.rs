// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sync & Devices panel (`views/sync_diagnostics.rs`, Seam `W10-S5` / `G01` + P0/P1 Showcases).
//!
//! Displays real Private Base sync status (`VaultSyncSummary`), manual **Sync Now**
//! (`SyncNowVirtualDevice`), Pause/Resume sync (`SetSyncRunning`), Relay Balance usage bar,
//! Relay / Virtual Device endpoint configuration (persisted via `settings_store`), **Link a
//! Device** (`CreateDeviceInvite` QR + copy + `JoinVaultWithInvite`), **Pair on Same Wi-Fi
//! (Offline LAN QR)** (`CreateLanPairingOffer`, pending 6-digit confirmations, `known_peers`),
//! and expandable `inspect_sync()` diagnostics.

use cipharx_core::qr::{ErrorCorrection, QrMatrix};
use cipharx_crypto::secret::{ExposeSecret, secret_string};
use cipharx_store::SyncBadgeState;
use cipharx_theme::{CipharxExt, Kit, icons};
use rune::{El, FileDialogOptions, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Divider, Progress};

use crate::desktop::security;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{PillTone, field_card, field_row, status_pill};
use crate::views::totp_well;
use crate::worker::WorkerCommand;

/// Render the Sync & Devices panel (`Settings -> Sync & Devices`, `§4.5` frozen entry point).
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

    let status_card = build_sync_status_card(state, unlocked, has_worker, compact, k, ext);
    let link_device_card = build_device_linking_card(unlocked, has_worker, k, ext);
    let lan_pairing_card = build_lan_pairing_card(unlocked, has_worker, k, ext);
    let inspector_card = build_inspector_card(unlocked, has_worker, k, ext);

    col()
        .key("sync-diag/root")
        .w_full()
        .gap(12.0)
        .child(status_card)
        .child(link_device_card)
        .child(lan_pairing_card)
        .child(inspector_card)
}

fn build_sync_status_card(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let mut card = field_card("sync-diag/status-card")
        .title("Private Base Sync Status")
        .gap(10.0);

    let is_running = unlocked
        .sync_summary
        .as_ref()
        .is_some_and(|s| s.is_sync_running);

    let controls = row()
        .key("sync-diag/controls")
        .gap(6.0)
        .items_center()
        .flex_wrap()
        .child(
            crate::views::components::scroll_safe_disabled(
                Button::new("Sync Now")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::REFRESH_CW)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::SyncNowVirtualDevice);
                            tx.announce(
                                "Syncing with Virtual Device and peers",
                                LiveRegion::Polite,
                            );
                        }
                    }),
                !has_worker,
                ButtonVariant::Contrast,
                k,
            )
            .build(k)
            .key("sync-diag/sync-now-btn"),
        )
        .child(
            crate::views::components::scroll_safe_disabled(
                Button::new(if is_running {
                    "Pause Sync"
                } else {
                    "Resume Sync"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(worker) = &s.worker {
                        let _ = worker.send(WorkerCommand::SetSyncRunning {
                            running: !is_running,
                        });
                        tx.announce(
                            if is_running {
                                "Pausing Private Base sync"
                            } else {
                                "Resuming Private Base sync"
                            },
                            LiveRegion::Polite,
                        );
                    }
                }),
                !has_worker,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("sync-diag/toggle-sync-btn"),
        )
        .child(
            crate::views::components::scroll_safe_disabled(
                Button::new("Refresh")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::RefreshSyncStatus);
                            tx.announce("Refreshing sync status", LiveRegion::Polite);
                        }
                    }),
                !has_worker,
                ButtonVariant::GhostMuted,
                k,
            )
            .build(k)
            .key("sync-diag/refresh-btn"),
        );

    if let Some(summary) = &unlocked.sync_summary {
        let (badge_icon, badge_tone) = match summary.badge {
            SyncBadgeState::Synced => (&icons::raw::CIRCLE_CHECK, PillTone::Success),
            SyncBadgeState::Syncing => (&icons::raw::REFRESH_CW, PillTone::Accent),
            SyncBadgeState::Offline => (&icons::raw::WIFI_OFF, PillTone::Muted),
            SyncBadgeState::Parked { .. } => (&icons::raw::INBOX, PillTone::Accent),
            SyncBadgeState::Paused => (&icons::raw::CLOCK, PillTone::Warning),
            SyncBadgeState::Attention => (&icons::raw::TRIANGLE_ALERT, PillTone::Danger),
        };

        card = card
            .child(
                row()
                    .key("sync-diag/header-row")
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(8.0)
                    .flex_wrap()
                    .child(status_pill(
                        "sync-diag/status-pill",
                        summary.label.clone(),
                        Some(badge_icon),
                        badge_tone,
                        k,
                        ext,
                    ))
                    .child(controls),
            )
            .child(
                field_row(
                    "sync-diag/metrics-row",
                    "Peers & queue",
                    text(format!(
                        "{} connected peer{} · {} pending change{} · {} parked",
                        summary.connected_peers,
                        if summary.connected_peers == 1 {
                            ""
                        } else {
                            "s"
                        },
                        summary.pending_changes,
                        if summary.pending_changes == 1 {
                            ""
                        } else {
                            "s"
                        },
                        summary.parked_updates,
                    ))
                    .font(ext.ui_tabular)
                    .color(k.c.text_muted)
                    .wrap(),
                )
                .stacked(compact)
                .build(k),
            );

        if let Some(peer_addr) = &summary.local_peer_addr {
            card = card.child(
                field_row(
                    "sync-diag/peer-addr",
                    "Local peer",
                    text(peer_addr.as_str())
                        .font(ext.secret_mono)
                        .color(k.c.text_muted)
                        .selectable(true)
                        .truncate(),
                )
                .stacked(compact)
                .build(k),
            );
        }

        let vd_display = summary
            .virtual_device_endpoint
            .as_deref()
            .or(state.client_config.virtual_device.as_deref())
            .unwrap_or("Not configured (peer-to-peer / relay only)");
        card = card.child(
            field_row(
                "sync-diag/vd-endpoint",
                "Virtual Device",
                text(vd_display)
                    .font(ext.secret_mono)
                    .color(k.c.text_muted)
                    .truncate(),
            )
            .stacked(compact)
            .build(k),
        );

        let relay_display = state
            .client_config
            .relay_endpoint
            .as_deref()
            .unwrap_or("Private Base default relay");
        card = card.child(
            field_row(
                "sync-diag/relay-endpoint",
                "Relay URL",
                text(relay_display)
                    .font(ext.secret_mono)
                    .color(k.c.text_muted)
                    .truncate(),
            )
            .stacked(compact)
            .trailing(
                Button::new("Set from Clipboard")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(|_s: &mut AppState, tx: &mut Tx| {
                        tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                            let val = content.text().trim();
                            if val.starts_with("https://") || val.starts_with("http://") {
                                s.client_config.relay_endpoint = Some(val.to_owned());
                                security::persist_app_settings_async(s);
                                tx.announce(
                                    "Saved custom Private Base relay URL (re-open vault to reconnect)",
                                    LiveRegion::Polite,
                                );
                            } else {
                                tx.announce(
                                    "Copy an https:// relay endpoint URL to the clipboard first",
                                    LiveRegion::Assertive,
                                );
                            }
                        });
                    })
                    .build(k)
                    .key("sync-diag/set-relay-btn"),
            )
            .build(k),
        );

        // Relay balance usage bar (when reported by Private Base)
        if let (Some(used), Some(limit)) = (
            summary.relay_balance_used_bytes,
            summary.relay_balance_limit_bytes,
        ) && limit > 0
        {
            let frac = (used as f32 / limit as f32).clamp(0.0, 1.0);
            card = card.child(
                col()
                    .key("sync-diag/relay-balance")
                    .w_full()
                    .gap(4.0)
                    .child(
                        row()
                            .key("sync-diag/relay-balance-head")
                            .w_full()
                            .justify_between()
                            .items_center()
                            .child(
                                text("Relay Transfer Balance")
                                    .key("sync-diag/relay-balance-label")
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_muted),
                            )
                            .child(
                                text(format!("{} / {}", format_bytes(used), format_bytes(limit)))
                                    .key("sync-diag/relay-balance-val")
                                    .font(ext.ui_tabular)
                                    .color(k.c.text_faint),
                            ),
                    )
                    .child(
                        Progress::new(Some(frac))
                            .height(6.0)
                            .color(if frac > 0.85 {
                                k.c.warning.fg
                            } else {
                                k.c.bg_accent
                            })
                            .track_color(k.c.layer_03)
                            .build(k)
                            .key("sync-diag/relay-balance-bar"),
                    ),
            );
        }

        if summary.is_stuck || !summary.blocking_conditions.is_empty() {
            let desc = if summary.blocking_conditions.is_empty() {
                "Sync appears stalled. Use Inspect Sync below to diagnose peer connectivity."
                    .to_owned()
            } else {
                summary.blocking_conditions.join(" · ")
            };
            card = card.child(
                Callout::warning()
                    .title("Sync Attention Needed")
                    .description(desc)
                    .build(k)
                    .key("sync-diag/blocking-callout"),
            );
        }
    } else {
        card = card.child(
            row()
                .key("sync-diag/empty-row")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .flex_wrap()
                .child(
                    text("Local-only mode or sync status not yet loaded. Press Refresh to query Private Base.")
                        .key("sync-diag/empty-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(controls),
        );
    }

    card.build(k, ext)
}

fn build_device_linking_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let mut card = field_card("sync-diag/link-card")
        .title("Link a Device (Private Base Invite)")
        .gap(10.0)
        .child(
            text("Generate a single-use encrypted Private Base enrolment invite to link another laptop or phone to this vault, or join an existing account using an invite token.")
                .key("sync-diag/link-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("sync-diag/link-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Create Device Invite")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::QR_CODE)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::CreateDeviceInvite);
                                    tx.announce(
                                        "Generating Private Base device invite",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Contrast,
                        k,
                    )
                    .build(k)
                    .key("sync-diag/create-invite-btn"),
                )
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Join with Clipboard Invite")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::LINK)
                            .press_on_return(true)
                            .on_press(|_s: &mut AppState, tx: &mut Tx| {
                                tx.read_clipboard(|_s: &mut AppState, content, tx: &mut Tx| {
                                    let token = content.text().trim().to_owned();
                                    if token.is_empty() {
                                        tx.announce(
                                            "Copy a Private Base device invite token first",
                                            LiveRegion::Assertive,
                                        );
                                        return;
                                    }
                                    let mut opts = FileDialogOptions::new()
                                        .add_to_recent(false)
                                        .filter("CiphArx Vault Database", &["db"]);
                                    opts.title = "Choose Local Vault Path for Joined Account".into();
                                    opts.file_name = Some("personal.db".into());
                                    tx.save_file(opts, move |s: &mut AppState, res, tx: &mut Tx| {
                                        if let Ok(Some(path)) = res
                                            && let Some(worker) = &s.worker
                                    {
                                        let _ = worker.send(WorkerCommand::JoinVaultWithInvite {
                                            path,
                                            invite_token: secret_string(token),
                                        });
                                        tx.announce(
                                            "Joining Private Base account via invite",
                                            LiveRegion::Polite,
                                        );
                                    }
                                });
                            });
                        }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("sync-diag/join-invite-btn"),
                ),
        );

    if let Some(invite) = &unlocked.pending_device_invite {
        let token_str = invite.expose_secret().to_owned();
        let copy_token = token_str.clone();
        let qr_el = QrMatrix::encode_secret(invite, ErrorCorrection::Medium)
            .ok()
            .map(|matrix| {
                totp_well::qr_canvas_with_prefix(
                    "sync-invite-qr",
                    &matrix,
                    180.0,
                    "Private Base device invite QR",
                    k,
                )
            });

        let mut invite_well = field_card("sync-diag/invite-well").well().gap(8.0);
        if let Some(qr) = qr_el {
            invite_well = invite_well.child(
                row()
                    .key("sync-diag/invite-qr-wrap")
                    .w_full()
                    .justify_center()
                    .child(qr),
            );
        }
        invite_well = invite_well.child(
            row()
                .key("sync-diag/invite-copy-row")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text("Active single-use invite ready (concealed)")
                        .key("sync-diag/invite-ready-text")
                        .font(k.ty.small_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new("Copy Invite")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::COPY)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            let secs = security::configured_clipboard_clear_secs();
                            security::copy_secret_with_countdown(
                                s,
                                "Device invite token",
                                &copy_token,
                                secs,
                                tx,
                            );
                        })
                        .build(k)
                        .key("sync-diag/copy-invite-btn"),
                ),
        );
        card = card.child(invite_well.build(k, ext));
    }

    card.build(k, ext)
}

fn build_lan_pairing_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let mut card = field_card("sync-diag/lan-card")
        .title("Pair on Same Wi-Fi (Offline LAN QR)")
        .gap(10.0)
        .child(
            text("Pair nearby devices directly over your local network with zero internet or relay servers, verified by a 6-digit SAS code.")
                .key("sync-diag/lan-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("sync-diag/lan-actions")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Show LAN Pairing QR")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::QR_CODE)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::CreateLanPairingOffer);
                                    tx.announce(
                                        "Generating offline LAN pairing QR",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("sync-diag/lan-offer-btn"),
                ),
        );

    if let Some(offer) = &unlocked.lan_pairing_offer {
        let payload_copy = offer.payload.clone();
        let qr_el = QrMatrix::encode_str(&offer.payload, ErrorCorrection::Medium)
            .ok()
            .map(|matrix| {
                totp_well::qr_canvas_with_prefix(
                    "sync-lan-qr",
                    &matrix,
                    180.0,
                    "Offline LAN pairing QR code",
                    k,
                )
            });

        let mut offer_well = field_card("sync-diag/lan-offer-well").well().gap(8.0);
        if let Some(qr) = qr_el {
            offer_well = offer_well.child(
                row()
                    .key("sync-diag/lan-qr-wrap")
                    .w_full()
                    .justify_center()
                    .child(qr),
            );
        }
        offer_well = offer_well.child(
            row()
                .key("sync-diag/lan-offer-meta")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text(format!("Peer addr: {}", offer.peer_addr_compact))
                        .key("sync-diag/lan-offer-addr")
                        .font(ext.secret_mono)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new("Copy Payload")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::COPY)
                        .press_on_return(true)
                        .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                            tx.copy(payload_copy.clone());
                            tx.announce("Copied LAN pairing payload", LiveRegion::Polite);
                        })
                        .build(k)
                        .key("sync-diag/lan-copy-btn"),
                ),
        );
        card = card.child(offer_well.build(k, ext));
    }

    if !unlocked.pending_lan_confirmations.is_empty() {
        for (idx, pending) in unlocked.pending_lan_confirmations.iter().enumerate() {
            let nonce = pending.nonce;
            let peer_short = encode_hex_prefix(pending.remote_peer_id.as_bytes(), 6);
            card = card.child(
                field_card(format!("sync-diag/lan-confirm/{idx}"))
                    .well()
                    .gap(8.0)
                    .child(
                        row()
                            .key(format!("sync-diag/lan-confirm-row/{idx}"))
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap(8.0)
                            .flex_wrap()
                            .child(
                                col()
                                    .key(format!("sync-diag/lan-confirm-copy/{idx}"))
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(2.0)
                                    .child(
                                        text(format!(
                                            "Incoming LAN peer ({peer_short}…) · SAS {}",
                                            pending.confirmation_code
                                        ))
                                        .key(format!("sync-diag/lan-confirm-title/{idx}"))
                                        .font(k.ty.ui_medium)
                                        .color(k.c.text_strong),
                                    )
                                    .child(
                                        text(
                                            "Confirm this 6-digit code matches the joining device.",
                                        )
                                        .key(format!("sync-diag/lan-confirm-sub/{idx}"))
                                        .font(k.ty.text_xsmall)
                                        .color(k.c.text_muted),
                                    ),
                            )
                            .child(
                                row()
                                    .key(format!("sync-diag/lan-confirm-btns/{idx}"))
                                    .gap(6.0)
                                    .items_center()
                                    .child(
                                        Button::new("Approve")
                                            .variant(ButtonVariant::Contrast)
                                            .control_size(ControlSize::Small)
                                            .press_on_return(true)
                                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                                if let Some(worker) = &s.worker {
                                                    let _ = worker.send(
                                                        WorkerCommand::ConfirmLanPairing {
                                                            nonce,
                                                            approve: true,
                                                        },
                                                    );
                                                    tx.announce(
                                                        "Approved LAN peer pairing",
                                                        LiveRegion::Polite,
                                                    );
                                                }
                                            })
                                            .build(k)
                                            .key(format!("sync-diag/lan-approve-btn/{idx}")),
                                    )
                                    .child(
                                        Button::new("Decline")
                                            .variant(ButtonVariant::Outline)
                                            .control_size(ControlSize::Small)
                                            .press_on_return(true)
                                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                                if let Some(worker) = &s.worker {
                                                    let _ = worker.send(
                                                        WorkerCommand::ConfirmLanPairing {
                                                            nonce,
                                                            approve: false,
                                                        },
                                                    );
                                                    tx.announce(
                                                        "Declined LAN peer pairing",
                                                        LiveRegion::Polite,
                                                    );
                                                }
                                            })
                                            .build(k)
                                            .key(format!("sync-diag/lan-decline-btn/{idx}")),
                                    ),
                            ),
                    )
                    .build(k, ext),
            );
        }
    }

    if !unlocked.known_peers.is_empty() {
        card = card.child(Divider::horizontal().build(k).key("sync-diag/peers-div"));
        for (idx, peer) in unlocked.known_peers.iter().enumerate() {
            let peer_short = encode_hex_prefix(peer.peer_id.as_bytes(), 8);
            card = card.child(
                row()
                    .key(format!("sync-diag/known-peer/{idx}"))
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(8.0)
                    .child(
                        text(format!("Peer {peer_short}… ({})", peer.peer_addr_compact))
                            .key(format!("sync-diag/known-peer-id/{idx}"))
                            .font(ext.secret_mono)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(
                        format!("sync-diag/known-peer-purpose/{idx}"),
                        peer.purpose.as_str(),
                        None,
                        PillTone::Muted,
                        k,
                        ext,
                    )),
            );
        }
    }

    card.build(k, ext)
}

fn build_inspector_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let mut card = field_card("sync-diag/inspector-card")
        .title("Sync Inspector Diagnostics")
        .gap(10.0)
        .child(
            row()
                .key("sync-diag/inspector-head")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text("Inspect Private Base peer transport, CRDT queue, and Virtual Device state.")
                        .key("sync-diag/inspector-desc")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Run Sync Inspector")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::TERMINAL)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::InspectSync);
                                    tx.announce(
                                        "Loading Private Base sync inspector report",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("sync-diag/inspect-btn"),
                ),
        );

    if let Some(report) = &unlocked.sync_inspector_text {
        card = card.child(
            field_card("sync-diag/inspector-well")
                .well()
                .child(
                    text(report.as_str())
                        .key("sync-diag/inspector-text")
                        .font(ext.secret_mono)
                        .color(k.c.text_base)
                        .selectable(true)
                        .wrap()
                        .w_full(),
                )
                .build(k, ext),
        );
    }

    card.build(k, ext)
}

fn encode_hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
