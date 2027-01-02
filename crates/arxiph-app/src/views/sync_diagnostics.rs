// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sync & Devices panel (`views/sync_diagnostics.rs`, Seam `W10-S5` / `G01` + P0/P1 Showcases).
//!
//! Displays real Private Base sync status (`VaultSyncSummary`, refreshed automatically every few
//! seconds while visible via `AppState::poll`), manual **Sync Now** (`SyncNow`; the optional
//! Virtual Device shows as "Not set up", never an error), Pause/Resume sync (`SetSyncRunning`),
//! Relay Balance usage bar,
//! Relay / Virtual Device endpoint configuration (persisted via `settings_store`), **Link a
//! Device** (`CreateDeviceInvite` QR + copy + `JoinVaultWithInvite`, plus **Scan Device Invite**
//! on devices with a camera scanner, see [`crate::views::sync_scan`]), **Pair on Same Wi-Fi
//! (Offline LAN QR)** (`CreateLanPairingOffer`, pending 6-digit confirmations, `known_peers`),
//! and expandable `inspect_sync()` diagnostics.

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::{
    DeviceLinkState, RelayBalanceScope, RelayBalanceSummary, SyncBadgeState, VaultSyncSummary,
};
use arxiph_theme::{ArxiphExt, Kit, icons};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use rune::{El, LiveRegion, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Divider, Field, Progress, TextInput,
};

use crate::desktop::security;
use crate::invite_scan_state::{BroadcastPhase, InviteBroadcastView};
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{PillTone, field_card, field_row, status_pill};
use crate::views::totp_well;
use crate::worker::WorkerCommand;

/// `true` when the hosted Virtual Device waits only on a Private Base sign-in (signed out).
#[must_use]
pub fn needs_virtual_device_sign_in(unlocked: &ZeroizingVaultState) -> bool {
    !unlocked.contacts.account.signed_in
        && unlocked.sync_summary.as_ref().is_some_and(|s| {
            s.virtual_device.access == arxiph_store::VirtualDeviceAccess::SignInRequired
        })
}

/// Render the Sync & Devices panel (`Settings -> Sync & Devices`, `§4.5` frozen entry point).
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
    if unlocked.security_prompt.kind == crate::state::SecurityPromptKind::ShareAccountPassword {
        crate::views::settings::mount_security_prompt_dialog(unlocked, has_worker, k, layer);
    }

    let status_card = build_sync_status_card(state, unlocked, has_worker, compact, k, ext);
    let this_device_card = build_this_device_card(unlocked, has_worker, compact, k, ext);
    let vd_signin_card = needs_virtual_device_sign_in(unlocked).then(|| {
        crate::views::account_settings::signin_card(
            unlocked,
            compact,
            k.text_size(arxiph_theme::metrics::FIELD_LABEL_W),
            crate::views::account_settings::SigninPlacement::VirtualDevice,
            k,
            ext,
        )
    });
    let link_device_card = build_device_linking_card(unlocked, has_worker, compact, k, ext);
    let lan_pairing_card = build_lan_pairing_card(unlocked, has_worker, compact, k, ext);
    let inspector_card = build_inspector_card(unlocked, has_worker, k, ext);

    let mut root = col().key("sync-diag/root").w_full().gap(12.0);
    if unlocked.pending_device_invite.is_some() {
        // Surface an active device invite QR immediately at the top so desktop and phone users
        // can scan or copy it without scrolling past sync diagnostics.
        root = root
            .child(link_device_card)
            .child(status_card)
            .child(this_device_card)
            .children(vd_signin_card);
    } else {
        root = root
            .child(status_card)
            .child(this_device_card)
            .children(vd_signin_card)
            .child(link_device_card);
    }
    root.child(lan_pairing_card).child(inspector_card)
}

/// Label of the Sync Now button while a sync it started is running.
pub const SYNC_NOW_RUNNING: &str = "Syncing…";

/// Start a "Sync now": the button shows [`SYNC_NOW_RUNNING`] and is disabled until the worker
/// answers with `WorkerEvent::SyncNowFinished`.
fn start_sync_now(s: &mut AppState, tx: &mut Tx) {
    if let Some(worker) = &s.worker {
        let _ = worker.send(WorkerCommand::SyncNow);
        if let Some(u) = s.unlocked_mut() {
            u.sync_now_running = true;
            u.sync_now_result = None;
        }
        tx.announce("Syncing with your devices", LiveRegion::Polite);
    }
}

/// "Synced 5s ago" or the error of the last Sync now; nothing before the first press.
fn sync_now_result_line(unlocked: &ZeroizingVaultState, k: &Kit) -> Option<El> {
    let (message, color) = match unlocked.sync_now_result.as_ref()? {
        Ok(at_secs) => (
            sync_now_done_text(*at_secs, unlocked.totp_now_unix_secs),
            k.c.text_muted,
        ),
        Err(message) => (message.clone(), k.c.danger.fg),
    };
    Some(
        text(message)
            .key("sync-diag/sync-now-result")
            .font(k.ty.text_xsmall)
            .color(color)
            .wrap()
            .w_full(),
    )
}

/// "Next try in 6m." while Arxiph holds Virtual Device connects back (rate limit, renewal not
/// due, failure backoff); `None` when a connect may run now.
#[must_use]
pub fn vd_retry_text(retry_after_unix_secs: Option<u64>, now_secs: u64) -> Option<String> {
    let wait = retry_after_unix_secs?
        .checked_sub(now_secs)
        .filter(|w| *w > 0)?;
    Some(if wait < 60 {
        format!("Next try in {wait}s.")
    } else if wait < 3_600 {
        format!("Next try in {}m.", wait.div_ceil(60))
    } else {
        format!("Next try in {}h.", wait.div_ceil(3_600))
    })
}

/// Text for a finished Sync now at `at_secs`, seen at `now_secs`.
#[must_use]
pub fn sync_now_done_text(at_secs: u64, now_secs: u64) -> String {
    let ago = now_secs.saturating_sub(at_secs);
    if ago < 60 {
        "Synced just now".to_owned()
    } else if ago < 3_600 {
        format!("Synced {}m ago", ago / 60)
    } else {
        format!("Synced {}h ago", ago / 3_600)
    }
}

fn build_sync_status_card(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = field_card("sync-diag/status-card")
        .title("Private Base Sync Status")
        .gap(10.0);

    let is_paused = unlocked
        .sync_summary
        .as_ref()
        .map_or(state.sync_paused, |s| s.is_sync_paused);

    let sync_now_running = unlocked.sync_now_running;
    let controls = row()
        .key("sync-diag/controls")
        .gap(6.0)
        .items_center()
        .flex_wrap()
        .child(
            crate::views::components::scroll_safe_disabled(
                Button::new(if sync_now_running {
                    SYNC_NOW_RUNNING
                } else {
                    "Sync Now"
                })
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::REFRESH_CW)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| start_sync_now(s, tx)),
                !has_worker || sync_now_running,
                ButtonVariant::Contrast,
                k,
            )
            .build(k)
            .key("sync-diag/sync-now-btn"),
        )
        .child(
            crate::views::components::scroll_safe_disabled(
                Button::new(if is_paused {
                    "Resume Sync"
                } else {
                    "Pause Sync"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    let currently_paused = s
                        .unlocked()
                        .and_then(|u| u.sync_summary.as_ref())
                        .map_or(s.sync_paused, |sum| sum.is_sync_paused);
                    let next_running = currently_paused;
                    s.sync_paused = !next_running;
                    security::persist_app_settings_async(s);
                    if let Some(worker) = &s.worker {
                        let _ = worker.send(WorkerCommand::SetSyncRunning {
                            running: next_running,
                        });
                        tx.announce(
                            if next_running {
                                "Resuming Private Base sync"
                            } else {
                                "Pausing Private Base sync"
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
            .children(sync_now_result_line(unlocked, k))
            .child(
                field_row(
                    "sync-diag/metrics-row",
                    "Devices & queue",
                    text(format!(
                        "{} connected device{} · {} pending change{} · {} parked",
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

        card = card.child(build_devices_list(
            summary,
            unlocked.totp_now_unix_secs.saturating_mul(1_000),
            k,
            ext,
        ));
        card = card.child(build_local_network_row(&summary.lan_discovery, compact, k));

        if let Some(peer_addr) = &summary.local_peer_addr {
            card = card.child(
                field_row(
                    "sync-diag/peer-addr",
                    "Peer address",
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

        // The Virtual Device is an optional off-device copy; peer-to-peer sync between the
        // owner's devices is the normal free setup, so "none" is a quiet neutral status. The
        // hosted Private Base Virtual Device reports its own status; a self-configured endpoint
        // (settings or `ARXIPH_PRIVATEBASE_VD_ADDR`) shows as before.
        let hosted = &summary.virtual_device;
        let vd_endpoint = summary
            .virtual_device_endpoint
            .as_deref()
            .or(state.client_config.virtual_device.as_deref())
            .filter(|_| !hosted.is_attached());
        let (vd_headline, vd_detail) = hosted.status_text(unlocked.contacts.account.signed_in);
        // Not connected: the Private Base code says which step refused (support can act on it).
        let vd_detail = match hosted.code {
            Some(code)
                if !hosted.is_attached()
                    && hosted.access != arxiph_store::VirtualDeviceAccess::SignInRequired =>
            {
                format!("{vd_detail} (E{code})")
            }
            _ => vd_detail.to_owned(),
        };
        // E5029 has no date to wait for: never a countdown.
        let vd_retry = hosted
            .retry_after_unix_secs
            .filter(|_| !hosted.is_claimed_by_other_storage());
        let vd_detail = match vd_retry_text(vd_retry, unlocked.totp_now_unix_secs) {
            Some(retry) => format!("{vd_detail} {retry}"),
            None => vd_detail,
        };
        let vd_value = match vd_endpoint {
            Some(endpoint) => text(endpoint)
                .key("sync-diag/vd-value")
                .font(ext.secret_mono)
                .color(k.c.text_muted)
                .truncate(),
            None => col()
                .key("sync-diag/vd-value")
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(vd_headline)
                        .key("sync-diag/vd-status")
                        .font(k.ty.ui_compact)
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(
                    text(vd_detail)
                        .key("sync-diag/vd-detail")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap(),
                )
                .children(hosted.is_attached().then(|| {
                    crate::views::account_settings::virtual_device_pricing_notice(
                        "sync-diag/vd-pricing-notice",
                        k,
                    )
                })),
        };
        card = card.child(
            field_row("sync-diag/vd-endpoint", "Virtual Device", vd_value)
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

        // Relay balance as Private Base reports it: this device's own estimate, the account's
        // balance (relay-reported), or no limit at all.
        if let Some(balance) = &summary.relay_balance {
            card = card.child(build_relay_balance(balance, k, ext));
        }

        if summary.finishing_first_sync && summary.blocking_conditions.is_empty() {
            card = card.child(
                Callout::info()
                    .title("Finishing first sync…")
                    .description(
                        "Some data from your other device is still being set up on this one. This finishes on its own.",
                    )
                    .build(k)
                    .key("sync-diag/first-sync-callout"),
            );
        } else if summary.is_stuck || !summary.blocking_conditions.is_empty() {
            card = card.child(build_attention_callout(
                summary,
                unlocked.sync_attention_details_open,
                k,
                ext,
            ));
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
                    text("Checking sync status…")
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

/// Encoding plan produced by [`encode_device_invite_qr`] for a Private Base device invite token.
#[derive(Clone)]
pub enum InviteQrPlan {
    /// Fits in a single scannable QR code (Low ECC text or compact decoded bytes).
    Single {
        matrix: QrMatrix,
        token_bytes: usize,
        encoded_bytes: usize,
        used_raw_bytes: bool,
    },
    /// Exceeds single Version-40 Low ECC capacity (2,953 bytes) due to post-quantum ML-DSA-65
    /// signatures; encoded as scannable Private Base multi-frame pairing QR codes.
    MultiFrame {
        frames: Vec<QrMatrix>,
        token_bytes: usize,
    },
    /// Could not be represented as QR codes; surface an explicit copy fallback rather than blank space.
    TooLarge { token_bytes: usize, reason: String },
}

/// Measure a Private Base device invite token and produce the best scannable QR representation:
/// 1. Measure UTF-8 token length (logging size only, never token contents).
/// 2. Try Low ECC on the UTF-8 string directly (up to 2,953 bytes).
/// 3. If it looks like base64 / base64url text and exceeds single-QR capacity, decode raw bytes
///    (~25% smaller) and try Low ECC binary QR encoding.
/// 4. If it still exceeds Version-40 Low ECC (expected for hybrid post-quantum `EnrolmentInviteV2`
///    tokens with ML-DSA-65 signatures), split into Private Base `privatebase-pair://v1/f/...`
///    multi-frame QR codes (`DEFAULT_QR_FRAME_MAX_CHARS` = 800 chars/frame).
/// 5. Otherwise return `InviteQrPlan::TooLarge` so the UI displays an explicit fallback message.
#[must_use]
pub fn encode_device_invite_qr(invite: &SecretString) -> InviteQrPlan {
    let token = invite.expose_secret().trim();
    let token_bytes = token.len();

    if token_bytes == 0 {
        return InviteQrPlan::TooLarge {
            token_bytes: 0,
            reason: "Invite token was empty.".to_owned(),
        };
    }

    match QrMatrix::encode(token.as_bytes(), ErrorCorrection::Low) {
        Ok(matrix) => {
            tracing::debug!(
                token_bytes,
                modules = matrix.size(),
                "encoded device invite into single Low-ECC QR"
            );
            return InviteQrPlan::Single {
                matrix,
                token_bytes,
                encoded_bytes: token_bytes,
                used_raw_bytes: false,
            };
        }
        Err(err) => {
            tracing::info!(
                token_bytes,
                error = %err,
                "device invite exceeds single text QR; attempting raw-byte & multi-frame fallback"
            );
        }
    }

    // Attempt raw base64/base64url binary QR encoding (~25% smaller when token is base64 text).
    let decoded = URL_SAFE_NO_PAD
        .decode(token)
        .or_else(|_| URL_SAFE.decode(token))
        .or_else(|_| STANDARD.decode(token));
    if let Ok(raw_bytes) = decoded
        && !raw_bytes.is_empty()
    {
        let encoded_bytes = raw_bytes.len();
        if let Ok(matrix) = QrMatrix::encode(&raw_bytes, ErrorCorrection::Low) {
            tracing::info!(
                token_bytes,
                encoded_bytes,
                modules = matrix.size(),
                "encoded decoded device invite bytes into single Low-ECC QR"
            );
            return InviteQrPlan::Single {
                matrix,
                token_bytes,
                encoded_bytes,
                used_raw_bytes: true,
            };
        }
        tracing::info!(
            token_bytes,
            encoded_bytes,
            "decoded device invite still exceeds Version-40 Low-ECC QR capacity (2,953 bytes)"
        );
    }

    // Multi-frame Private Base pairing QR fallback (`privatebase-pair://v1/f/<digest>/<part>/<total>/<chunk>`).
    let max_frame_chars = privatebase::sync_engine::recovery_kit::DEFAULT_QR_FRAME_MAX_CHARS;
    match privatebase::sync_engine::recovery_kit::chunk_invite_token_into_frames(
        token,
        max_frame_chars,
    ) {
        Ok(frame_uris) if !frame_uris.is_empty() => {
            let mut frames = Vec::with_capacity(frame_uris.len());
            for uri in &frame_uris {
                match QrMatrix::encode_str(uri, ErrorCorrection::Low) {
                    Ok(matrix) => frames.push(matrix),
                    Err(err) => {
                        tracing::warn!(
                            token_bytes,
                            frame_len = uri.len(),
                            error = %err,
                            "failed to encode multi-frame pairing QR chunk"
                        );
                        return InviteQrPlan::TooLarge {
                            token_bytes,
                            reason: format!(
                                "Too large for QR ({token_bytes} bytes) — copy the invite token instead."
                            ),
                        };
                    }
                }
            }
            tracing::info!(
                token_bytes,
                frame_count = frames.len(),
                "encoded post-quantum device invite into multi-frame pairing QR sequence"
            );
            InviteQrPlan::MultiFrame {
                frames,
                token_bytes,
            }
        }
        Ok(_) => InviteQrPlan::TooLarge {
            token_bytes,
            reason: format!(
                "Too large for QR ({token_bytes} bytes) — copy the invite token instead."
            ),
        },
        Err(err) => {
            tracing::warn!(
                token_bytes,
                error = %err,
                "failed to split device invite into pairing QR frames"
            );
            InviteQrPlan::TooLarge {
                token_bytes,
                reason: format!(
                    "Too large for QR ({token_bytes} bytes) — copy the invite token instead."
                ),
            }
        }
    }
}

/// Last encoded device invite plan, keyed by a BLAKE3 digest of the invite (never the token).
type InviteQrCacheEntry = ([u8; 32], std::sync::Arc<InviteQrPlan>);
static INVITE_QR_CACHE: std::sync::Mutex<Option<InviteQrCacheEntry>> = std::sync::Mutex::new(None);

/// [`encode_device_invite_qr`] memoized for the invite currently on screen, so a view rebuilt
/// every frame does not re-encode (and re-log) a 50 KB post-quantum invite into dozens of QR
/// frames each time.
#[must_use]
pub fn cached_device_invite_qr(invite: &SecretString) -> std::sync::Arc<InviteQrPlan> {
    let key: [u8; 32] = blake3::hash(invite.expose_secret().trim().as_bytes()).into();
    let mut guard = INVITE_QR_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((cached_key, plan)) = guard.as_ref()
        && *cached_key == key
    {
        return std::sync::Arc::clone(plan);
    }
    let plan = std::sync::Arc::new(encode_device_invite_qr(invite));
    *guard = Some((key, std::sync::Arc::clone(&plan)));
    plan
}

fn build_device_linking_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let scan_btn = crate::views::sync_scan::scan_invite_button(
        unlocked.camera_scanner,
        unlocked.settings_invite_scan.as_ref(),
        has_worker,
        k,
    );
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
                .children(scan_btn)
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Join with Clipboard Invite")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::LINK)
                            .press_on_return(true)
                            .on_press(|_s: &mut AppState, tx: &mut Tx| {
                                tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                                    let token = content.text().trim().to_owned();
                                    if token.is_empty() {
                                        tx.announce(
                                            "Copy a Private Base device invite token first",
                                            LiveRegion::Assertive,
                                        );
                                        return;
                                    }
                                    s.join_settings_with_code(
                                        crate::resolve_mobile_vault_path(),
                                        token,
                                        tx,
                                    );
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

    if let Some(scan) = &unlocked.settings_invite_scan {
        card = card.child(crate::views::sync_scan::scan_status_well(scan, k, ext));
    }

    if let Some(view) = &unlocked.invite_broadcast {
        let mut invite_well = field_card("sync-diag/invite-well").well().gap(10.0);
        invite_well = invite_well.child(build_invite_broadcast(view, has_worker, compact, k, ext));
        if let Some(invite) = &unlocked.pending_device_invite {
            invite_well = invite_well.child(build_copy_invite_row(invite, k));
        }
        card = card.child(invite_well.build(k, ext));
    } else if let Some(invite) = &unlocked.pending_device_invite {
        let qr_size = if compact { 236.0 } else { 268.0 };
        let mut invite_well = field_card("sync-diag/invite-well").well().gap(10.0);
        // Fallback when the animated broadcast could not start (no back-channel endpoint).
        let plan = cached_device_invite_qr(invite);
        match *plan {
            InviteQrPlan::Single {
                ref matrix,
                token_bytes,
                encoded_bytes,
                used_raw_bytes,
            } => {
                let qr = totp_well::qr_canvas_with_prefix(
                    "sync-invite-qr",
                    matrix,
                    qr_size,
                    "Private Base device invite QR",
                    k,
                );
                invite_well = invite_well
                    .child(
                        row()
                            .key("sync-diag/invite-qr-wrap")
                            .w_full()
                            .justify_center()
                            .child(qr),
                    )
                    .child(
                        text(if used_raw_bytes {
                            format!(
                                "Compact binary QR ({encoded_bytes} bytes from {token_bytes}-char invite, Low ECC) — scan or copy below."
                            )
                        } else {
                            format!(
                                "Scannable device invite QR ({token_bytes} bytes, Low ECC) — scan from your other device or copy below."
                            )
                        })
                        .key("sync-diag/invite-qr-meta")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                    );
            }
            InviteQrPlan::MultiFrame { token_bytes, .. }
            | InviteQrPlan::TooLarge { token_bytes, .. } => {
                invite_well = invite_well.child(
                    Callout::warning()
                        .title("Copy the Invite Instead")
                        .description(format!(
                            "This post-quantum invite ({token_bytes} bytes) needs the animated QR, which could not start on this network. Copy it and paste it on your phone."
                        ))
                        .build(k)
                        .key("sync-diag/invite-too-large-callout"),
                );
            }
        }
        invite_well = invite_well.child(build_copy_invite_row(invite, k));
        card = card.child(invite_well.build(k, ext));
    }

    card.build(k, ext)
}

/// One plain sentence per cause; the raw engine detail sits behind "Details" and copies for
/// support.
fn build_attention_callout(
    summary: &arxiph_store::VaultSyncSummary,
    details_open: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut lines: Vec<String> = summary.blocking_conditions.clone();
    if lines.is_empty() {
        lines.push(
            "Sync appears stalled. Use Inspect Sync below to diagnose peer connectivity."
                .to_owned(),
        );
    }
    let mut body = col().key("sync-diag/attention-lines").w_full().gap(6.0);
    for (idx, line) in lines.iter().enumerate() {
        body = body.child(
            text(line.clone())
                .key(format!("sync-diag/attention-line/{idx}"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        );
    }
    let details = summary.blocking_details.join("\n");
    let mut well = field_card("sync-diag/blocking-callout")
        .well()
        .gap(8.0)
        .child(
            row()
                .key("sync-diag/attention-head")
                .w_full()
                .items_center()
                .gap(8.0)
                .child(
                    text("Sync needs attention")
                        .key("sync-diag/attention-title")
                        .font(k.ty.small_medium)
                        .color(k.c.warning.fg)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        )
        .child(body);
    if !details.is_empty() {
        let copy = details.clone();
        let mut actions = row()
            .key("sync-diag/attention-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new(if details_open {
                    "Hide Details"
                } else {
                    "Details"
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState, _tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.sync_attention_details_open = !u.sync_attention_details_open;
                    }
                })
                .build(k)
                .key("sync-diag/attention-details-btn"),
            );
        if details_open {
            actions = actions.child(
                Button::new("Copy Details")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::COPY)
                    .press_on_return(true)
                    .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                        tx.copy(copy.clone());
                        tx.announce("Copied sync details", LiveRegion::Polite);
                    })
                    .build(k)
                    .key("sync-diag/attention-copy-btn"),
            );
        }
        well = well.child(actions);
        if details_open {
            well = well.child(
                text(details)
                    .key("sync-diag/attention-details")
                    .font(ext.ui_tabular)
                    .color(k.c.text_muted)
                    .selectable(true)
                    .wrap()
                    .w_full(),
            );
        }
    }
    well.build(k, ext)
}

fn build_copy_invite_row(invite: &SecretString, k: &Kit) -> El {
    let copy_token = invite.expose_secret().to_owned();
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
        )
}

/// Animated fountain-coded invite QR (10 fps) with the phone's live progress and the SAS
/// confirmation, driven by the back-channel the phone opens from the first frame it reads.
fn build_invite_broadcast(
    view: &InviteBroadcastView,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    // 97-module Version-20 frames + 4-module quiet zone: 3 pt modules (315 pt) on desktop.
    let qr_size = if compact { 236.0 } else { 320.0 };
    let mut col_el = col().key("sync-diag/invite-anim").w_full().gap(10.0);

    let show_qr = matches!(
        view.phase,
        BroadcastPhase::WaitingForPhone | BroadcastPhase::Receiving | BroadcastPhase::Rejected
    );
    if show_qr && let Some(matrix) = &view.matrix {
        col_el = col_el.child(
            row()
                .key("sync-diag/invite-qr-wrap")
                .w_full()
                .justify_center()
                .child(totp_well::qr_canvas_with_quiet(
                    "sync-invite-qr",
                    matrix,
                    qr_size,
                    4,
                    "Animated device invite QR. Scan it with Arxiph on your phone.",
                    k,
                )),
        );
    }

    #[allow(clippy::cast_precision_loss)]
    let frac = if view.total == 0 {
        0.0
    } else {
        (view.recovered as f32 / view.total as f32).clamp(0.0, 1.0)
    };
    let (headline, detail) = match &view.phase {
        BroadcastPhase::WaitingForPhone => (
            "Waiting for phone".to_owned(),
            "On your phone press Scan Device Invite (Settings -> Sync & Devices) or Join from another device -> Scan Invite, and hold the camera on this moving code.".to_owned(),
        ),
        BroadcastPhase::Receiving => (
            format!("Phone receiving · {} of {}", view.recovered, view.total),
            "Keep the phone steady; frames can arrive in any order.".to_owned(),
        ),
        BroadcastPhase::ConfirmSas(_) => (
            "Compare the 4 words".to_owned(),
            "Your phone received and verified the invite. Approve only if it shows exactly these words.".to_owned(),
        ),
        BroadcastPhase::Linked => (
            "Phone approved".to_owned(),
            "The phone is joining your vault and will sync over Private Base.".to_owned(),
        ),
        BroadcastPhase::Rejected => (
            "Rejected".to_owned(),
            "The invite was not released. Scan again with the right phone, or create a new invite.".to_owned(),
        ),
    };

    let waiting = view.phase == BroadcastPhase::WaitingForPhone;
    col_el = col_el
        .child(
            row()
                .key("sync-diag/invite-progress-head")
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text(headline)
                        .key("sync-diag/invite-progress-title")
                        .font(k.ty.small_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(if view.is_animating() {
                    status_pill(
                        "sync-diag/invite-frame-pill",
                        format!("Frame {}", view.seq),
                        Some(&icons::raw::QR_CODE),
                        PillTone::Muted,
                        k,
                        ext,
                    )
                } else {
                    text("").key("sync-diag/invite-frame-pill").a11y_hidden()
                }),
        )
        .child(
            Progress::new(if waiting { None } else { Some(frac) })
                .height(8.0)
                .color(k.c.bg_accent)
                .track_color(k.c.layer_03)
                .build(k)
                .key("sync-diag/invite-progress")
                .label(if waiting {
                    "Waiting for phone".to_owned()
                } else {
                    format!("Phone received {} of {} frames", view.recovered, view.total)
                })
                .w_full(),
        )
        .child(
            text(detail)
                .key("sync-diag/invite-progress-detail")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if let BroadcastPhase::ConfirmSas(words) = &view.phase {
        let chips = crate::views::sync_scan::sas_chips("sync-diag/invite-sas", words, k, ext);
        col_el = col_el.child(chips).child(
            row()
                .key("sync-diag/invite-sas-actions")
                .w_full()
                .justify_center()
                .gap(8.0)
                .flex_wrap()
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Words Match")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::SHIELD_CHECK)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker
                                        .send(WorkerCommand::ConfirmInviteScan { approve: true });
                                    tx.announce("Approving phone", LiveRegion::Polite);
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Contrast,
                        k,
                    )
                    .build(k)
                    .key("sync-diag/invite-sas-confirm-btn"),
                )
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Don't Match")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::X)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker
                                        .send(WorkerCommand::ConfirmInviteScan { approve: false });
                                    tx.announce("Rejected phone", LiveRegion::Polite);
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("sync-diag/invite-sas-reject-btn"),
                ),
        );
    }
    col_el
}

fn build_lan_pairing_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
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
                .flex_wrap()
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
                )
                .children(crate::views::sync_scan::scan_lan_button(
                    unlocked.camera_scanner,
                    unlocked.settings_invite_scan.as_ref(),
                    has_worker,
                    k,
                ))
                .child(crate::views::sync_scan::clipboard_join_button(
                    "Join with Clipboard Code",
                    "sync-diag/lan-join-clipboard-btn",
                    has_worker,
                    k,
                )),
        );

    if let Some(offer) = &unlocked.lan_pairing_offer {
        let payload_copy = offer.payload.clone();
        let qr_size = if compact { 220.0 } else { 240.0 };
        let qr_el = QrMatrix::encode_str(&offer.payload, ErrorCorrection::Medium)
            .ok()
            .map(|matrix| {
                totp_well::qr_canvas_with_prefix(
                    "sync-lan-qr",
                    &matrix,
                    qr_size,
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

/// **Local network** row: whether this device finds the account's other devices on the local
/// network (Private Base LAN discovery), in plain words, refreshed with the rest of the card.
fn build_local_network_row(lan: &arxiph_store::LanDiscoverySummary, compact: bool, k: &Kit) -> El {
    let headline_color = if lan.needs_attention() {
        k.c.text_strong
    } else {
        k.c.text_base
    };
    let value = col()
        .key("sync-diag/lan-status-value")
        .w_full()
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(lan.headline())
                .key("sync-diag/lan-status")
                .role("status")
                .font(k.ty.ui_compact)
                .color(headline_color)
                .wrap(),
        )
        .children(lan.explanation().map(|sentence| {
            text(sentence)
                .key("sync-diag/lan-status-detail")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
        }));
    field_row("sync-diag/lan-status-row", "Local network", value)
        .stacked(compact)
        .build(k)
}

fn build_relay_balance(balance: &RelayBalanceSummary, k: &Kit, ext: &ArxiphExt) -> El {
    let exempt = balance.scope() == RelayBalanceScope::Exempt;
    let mut head = row()
        .key("sync-diag/relay-balance-head")
        .w_full()
        .justify_between()
        .items_center()
        .gap(8.0)
        .flex_wrap()
        .child(
            text(balance.title())
                .key("sync-diag/relay-balance-label")
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .wrap()
                .min_w(0.0),
        );
    if !exempt {
        head = head.child(
            text(format!(
                "{} of {}",
                format_bytes(balance.used_bytes),
                format_bytes(balance.limit_bytes)
            ))
            .key("sync-diag/relay-balance-val")
            .font(ext.ui_tabular)
            .color(k.c.text_faint),
        );
    }
    let mut block = col()
        .key("sync-diag/relay-balance")
        .w_full()
        .gap(4.0)
        .child(head);
    if !exempt && balance.limit_bytes > 0 {
        let frac = (balance.used_bytes as f32 / balance.limit_bytes as f32).clamp(0.0, 1.0);
        block = block.child(
            Progress::new(Some(frac))
                .height(6.0)
                .color(if balance.exhausted || frac > 0.85 {
                    k.c.warning.fg
                } else {
                    k.c.bg_accent
                })
                .track_color(k.c.layer_03)
                .build(k)
                .key("sync-diag/relay-balance-bar"),
        );
    }
    let note = match balance.refill_label() {
        Some(refill) => format!("{} {refill}.", balance.note()),
        None => balance.note().to_owned(),
    };
    block.child(
        text(note)
            .key("sync-diag/relay-balance-note")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    )
}

/// "Devices syncing": one row per other device Private Base knows, with its connection state,
/// the path of the last recorded connection (when one was recorded) and the last sync time.
fn build_devices_list(
    summary: &VaultSyncSummary,
    now_unix_ms: u64,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut list = col()
        .key("sync-diag/devices")
        .role("list")
        .label("Devices syncing")
        .w_full()
        .gap(6.0)
        .child(
            text("Devices syncing")
                .key("sync-diag/devices-title")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    if summary.devices.is_empty() {
        return list.child(
            text("No other device is connected yet.")
                .key("sync-diag/devices-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    for device in &summary.devices {
        let id = &device.device_id_hex;
        let tone = match device.state {
            DeviceLinkState::Synced => PillTone::Success,
            DeviceLinkState::CatchingUp | DeviceLinkState::Connecting => PillTone::Accent,
            DeviceLinkState::Paused => PillTone::Warning,
            DeviceLinkState::Error => PillTone::Danger,
            DeviceLinkState::Disconnected | DeviceLinkState::Offline => PillTone::Muted,
        };
        let label = device.device_label();
        let mut detail = String::new();
        if let Some(short_id) = label.secondary() {
            detail.push_str(short_id);
            detail.push_str(" · ");
        }
        // The open session's path when connected, else the last recorded one.
        if let Some(path) = device.current_path {
            detail.push_str("Now: ");
            detail.push_str(path.label());
            detail.push_str(" · ");
        } else if let Some(path) = device.last_path {
            detail.push_str("Last link: ");
            detail.push_str(path.label());
            detail.push_str(" · ");
        }
        detail.push_str(&device.last_sync_label(now_unix_ms));
        let name = capitalize_first(&label.primary());
        list = list.child(
            col()
                .key(format!("sync-diag/device/{id}"))
                .role("listitem")
                .label(format!("{name}, {}", device.state.label()))
                .w_full()
                .gap(2.0)
                .px(10.0)
                .py(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    row()
                        .key(format!("sync-diag/device-head/{id}"))
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap(8.0)
                        .child(
                            text(name)
                                .key(format!("sync-diag/device-name/{id}"))
                                .font(k.ty.ui_compact)
                                .color(k.c.text_base)
                                .selectable(true)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(status_pill(
                            format!("sync-diag/device-state/{id}"),
                            device.state.label(),
                            None,
                            tone,
                            k,
                            ext,
                        )),
                )
                .child(
                    text(detail)
                        .key(format!("sync-diag/device-detail/{id}"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    }
    list
}

/// Trimmed text of the "This device" name field.
fn device_name_draft(unlocked: &ZeroizingVaultState) -> &str {
    unlocked.device_name_edit.text.trim()
}

fn submit_device_name(s: &mut AppState, tx: &mut Tx) {
    let Some(unlocked) = s.unlocked() else {
        return;
    };
    let draft = device_name_draft(unlocked);
    if draft == unlocked.device_names.own_name().unwrap_or_default()
        || draft.chars().count() > arxiph_store::MAX_DEVICE_NAME_CHARS
    {
        return;
    }
    let name = draft.to_owned();
    if let Some(worker) = &s.worker {
        let _ = worker.send(WorkerCommand::SetOwnDeviceName { name });
        tx.announce("Renaming this device", LiveRegion::Polite);
    }
}

/// "This device": rename the current device (name synced end-to-end encrypted by Private Base;
/// the other devices show it in their device lists) and its short device id.
fn build_this_device_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let max = arxiph_store::MAX_DEVICE_NAME_CHARS;
    let draft = device_name_draft(unlocked);
    let saved = unlocked.device_names.own_name().unwrap_or_default();
    let can_save = has_worker && draft != saved;
    let own_hex = unlocked.device_names.own_device_hex.as_str();

    let input = TextInput::new(&unlocked.device_name_edit)
        .label("Device name")
        .placeholder("e.g. Sky's MacBook")
        .width(None)
        .on_edit_opt(|s: &mut AppState| s.unlocked_mut().map(|u| &mut u.device_name_edit))
        .on_change(move |s: &mut AppState, _tx: &mut Tx| {
            if let Some(u) = s.unlocked_mut() {
                // Hard cap at Private Base's limit (typed or pasted).
                if u.device_name_edit.text.chars().count() > max {
                    let cut: String = u.device_name_edit.text.chars().take(max).collect();
                    u.device_name_edit.replace_text(cut);
                }
                u.device_name_dirty = true;
            }
        })
        .on_submit(submit_device_name)
        .build(k)
        .key("sync-diag/device-name-input");

    let save = crate::views::components::scroll_safe_disabled(
        Button::new("Save Name")
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Small)
            .press_on_return(true)
            .on_press(submit_device_name),
        !can_save,
        ButtonVariant::Contrast,
        k,
    )
    .build(k)
    .key("sync-diag/device-name-save");

    let field = Field::new()
        .label("Device name")
        .suffix(format!("{}/{max}", draft.chars().count()))
        .control(input)
        .build(k)
        .key("sync-diag/device-name-field");

    let form = if compact {
        col()
            .key("sync-diag/device-name-form")
            .w_full()
            .gap(8.0)
            .child(field)
            .child(save)
    } else {
        row()
            .key("sync-diag/device-name-form")
            .w_full()
            .items_end()
            .gap(8.0)
            .child(
                col()
                    .key("sync-diag/device-name-grow")
                    .grow(1.0)
                    .min_w(0.0)
                    .child(field),
            )
            .child(save)
    };

    let mut card = field_card("sync-diag/this-device-card")
        .title("This Device")
        .gap(10.0)
        .child(form)
        .child(
            text("Your other devices show this name in their device lists. It syncs end-to-end encrypted, so relays and hosted servers cannot read it. Leave it blank to show only the device ID.")
                .key("sync-diag/device-name-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    if !own_hex.is_empty() {
        card = card.child(
            field_row(
                "sync-diag/device-id",
                "Device ID",
                text(arxiph_store::device_names::short_id(own_hex))
                    .font(ext.secret_mono)
                    .color(k.c.text_muted)
                    .selectable(true)
                    .truncate(),
            )
            .stacked(compact)
            .build(k),
        );
    }
    card.build(k, ext)
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

fn build_inspector_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    ext: &ArxiphExt,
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
