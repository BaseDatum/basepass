// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Faience Eclipse lock screen (`"lock/root"`): unified `38 pt` `--surf` titlebar, frameless
//! centered lock hero with `76x76` P2 Diamond Ring mark, subtle post-quantum badge (Ruling #4),
//! P1 parked-updates pill, first-run 2-field master password creation (zero demo fallback),
//! biometric & security-key triggers (honest Windows PRF & Linux biometric notices), damped
//! rejected-auth shake (`ext.auth_reject_secs`), and multi-tab Recovery Kit / `.privatebase-backup`
//! restore / QR device-approval dialog.

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_theme::{ArxiphExt, DISPLAY, Kit, brand, icons, metrics};
use rune::{
    Anim, Color, Cx, El, FileDialogOptions, LiveRegion, ScrollSpec, TextStyle, Tx, col, el, row,
    text,
};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Field, ProgressCircle, TextArea, TextInput,
};
use zeroize::Zeroizing;

use crate::desktop::ctap_prompt;
use crate::state::{
    AppState, LockRecoverySubTab, LockScreenMode, LockedState, RecoveryModalMode, UnlockMethod,
};
use crate::views::components::{self, PillTone};
use crate::views::totp_well;
use crate::worker::WorkerCommand;

/// Lock-screen primary heading style (`28/34`, Space Grotesk 700, `-0.56 pt` tracking).
const LOCK_TITLE_STYLE: TextStyle = TextStyle::new(28.0, 700.0)
    .family(DISPLAY)
    .lh(34.0)
    .tracking(-0.56);

/// Centered lock hero maximum width in logical points (`280 pt` input + `24 pt` side padding).
const LOCK_HERO_MAX_W: f32 = 340.0;

/// Full-detail P2 Diamond Ring mark size on the lock screen (`76 x 76 pt`, matching mockup).
const LOCK_BRAND_MARK_PT: f32 = 76.0;

/// Ambient radial glow radius behind the centered lock hero (`340 pt`).
const LOCK_GLOW_RADIUS_PT: f32 = 340.0;

/// Corner radius of the lock-screen master password input (`10 pt`).
const LOCK_INPUT_RADIUS_PT: f32 = 10.0;

/// Diameter of the eclipse progress ring framing the P2 mark during a non-password unlock.
const UNLOCK_RING_DIAMETER_PT: f32 = 108.0;
/// `ProgressCircle` outer box that paints a ring of [`UNLOCK_RING_DIAMETER_PT`] (7/8 ratio).
const UNLOCK_RING_SIZE_PT: f32 = UNLOCK_RING_DIAMETER_PT * 8.0 / 7.0;
/// Inset of the 76 pt P2 mark inside the centred unlock stage.
const UNLOCK_MARK_INSET_PT: f32 = (UNLOCK_RING_SIZE_PT - LOCK_BRAND_MARK_PT) * 0.5;
/// Starting tilt (radians) of the P2 mark as the eclipse opens.
const UNLOCK_MARK_TILT_RAD: f32 = -0.52;

/// Explicit v1 portable backup disclosure surfaced on restore & export panels (`G14`).
pub(crate) const PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING: &str = "Private Base v1 portable backups restore all encrypted vault items, folders, tags, and \
     passkeys. Large binary file attachments sync separately via encrypted blobs once online.";

fn current_reset_subtab(locked: &LockedState) -> LockRecoverySubTab {
    let stored = locked.recovery_modal.reset_subtab;
    if locked.qr_approval_request_uri.is_some() && stored == LockRecoverySubTab::KitWords {
        return LockRecoverySubTab::QrApprove;
    }
    stored
}

/// Submit master password from lock screen, validating first-run password confirmation (`G03`).
fn submit_lock_password(state: &mut AppState, tx: &mut Tx) {
    let now = state.clock;
    if let Some(locked) = state.locked_mut() {
        if locked.worker_startup_error.is_some() {
            return;
        }
        if locked.is_first_run {
            let pw = locked.password_edit.text.as_str();
            let confirm = locked.confirm_password_edit.text.as_str();
            if pw.is_empty() {
                locked.trigger_reject_shake(
                    "Enter a master password to create your vault",
                    now,
                    tx,
                );
                return;
            }
            if pw != confirm {
                locked.trigger_reject_shake(
                    "Master passwords do not match. Re-enter both fields.",
                    now,
                    tx,
                );
                return;
            }
        }
    }
    state.submit_password_unlock(tx);
}

/// Render the Faience Eclipse lock screen and mount any active Recovery Kit dialog, FIDO2 CTAP2
/// hardware security key prompt modal, or bottom-centered status toast into `layer`.
#[must_use]
pub fn view(
    state: &AppState,
    locked: &LockedState,
    cx: &Cx<AppState>,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let win_w = cx.window_width();
    let compact = win_w < crate::responsive_state::COMPACT_MAX_WIDTH;
    let safe = cx.safe_area();
    let safe_top = if safe[0].is_finite() && safe[0] > 0.0 {
        safe[0]
    } else {
        0.0
    };
    let safe_right = if safe[1].is_finite() && safe[1] > 0.0 {
        safe[1]
    } else {
        0.0
    };
    let safe_bottom = if safe[2].is_finite() && safe[2] > 0.0 {
        safe[2]
    } else {
        0.0
    };
    let safe_left = if safe[3].is_finite() && safe[3] > 0.0 {
        safe[3]
    } else {
        0.0
    };
    let keyboard_inset = {
        let raw = cx.keyboard_inset();
        if raw.is_finite() && raw > 0.0 {
            raw
        } else {
            0.0
        }
    };
    let titlebar_inset = if safe_top > 0.0 {
        0.0
    } else {
        cx.titlebar_inset()
    };
    let hero_max_w = crate::responsive_state::adapt_lock_screen_width(
        win_w,
        [safe_top, safe_right, safe_bottom, safe_left],
    )
    .min(LOCK_HERO_MAX_W);
    let input_height = if k.touch_controls() || compact {
        metrics::LOCK_INPUT_H.max(metrics::TOUCH_TARGET_MIN)
    } else {
        metrics::LOCK_INPUT_H
    };
    let alt_btn_min_h = if k.touch_controls() || compact {
        metrics::TOUCH_TARGET_MIN
    } else {
        0.0
    };
    let has_error = locked.error_message.is_some();
    let fatal_startup = locked.worker_startup_error.is_some();
    let unlock_method = match locked.view_mode() {
        LockScreenMode::Unlocking(method) => Some(method),
        LockScreenMode::Password => None,
    };
    let reduced_motion = cx.is_reduced_motion();

    let heading_el = if locked.is_first_run {
        text("Create Your Arxiph Vault")
            .key("lock/title")
            .role("heading")
            .font(k.text(LOCK_TITLE_STYLE))
            .color(k.c.text_strong)
            .wrap()
            .max_w_full()
    } else {
        row()
            .key("lock/title")
            .role("heading")
            .items_center()
            .justify_center()
            .gap(6.0)
            .max_w_full()
            .child(
                text(if unlock_method.is_some() {
                    "Unlocking..."
                } else {
                    "Unlock"
                })
                .key("lock/title-prefix")
                .font(k.text(LOCK_TITLE_STYLE))
                .color(k.c.text_strong)
                .nowrap(),
            )
            .child(brand::wordmark_styled(k, k.text(LOCK_TITLE_STYLE)).key("lock/title-brand"))
    };

    let mut meta_col = col()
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
                    text(if locked.is_first_run {
                        "Local-first encrypted vault · Zero server storage".to_owned()
                    } else {
                        format!("{} · Private Base E2EE", state.vault_name)
                    })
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
        );

    if locked.pending_recovery_kit_resume {
        meta_col = meta_col.child(
            components::status_pill(
                "lock/recovery-resume-badge",
                "Unlock to finish confirming your Recovery Kit",
                Some(&icons::raw::SHIELD_ALERT),
                PillTone::Warning,
                k,
                ext,
            )
            .max_w_full(),
        );
    }

    if locked.parked_updates_count > 0 {
        let count = locked.parked_updates_count;
        let label = format!(
            "{count} encrypted update{} parked while locked",
            if count == 1 { "" } else { "s" }
        );
        meta_col = meta_col.child(
            components::status_pill(
                "lock/parked-badge",
                label,
                Some(&icons::raw::INBOX),
                PillTone::Accent,
                k,
                ext,
            )
            .max_w_full(),
        );
    }

    let header = col()
        .key("lock/header")
        .w_full()
        .min_w(0.0)
        .items_center()
        .gap(8.0)
        .child(if unlock_method.is_some() {
            build_unlock_mark_stage(locked, k, reduced_motion)
        } else {
            brand::mark_l(k.dark, LOCK_BRAND_MARK_PT)
                .key("lock/brand-mark")
                .a11y_hidden()
        })
        .child(heading_el)
        .child(meta_col);

    let password_border = if has_error {
        k.c.danger.fg
    } else if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        ext.border_control
    };

    let pin_mode = state.pin_unlock_available && !locked.prefer_password && !locked.is_first_run;
    let mut password_input = TextInput::new(&locked.password_edit)
        .secure()
        .height(input_height)
        .placeholder(if locked.is_first_run {
            "Choose a strong master password"
        } else if pin_mode {
            "PIN"
        } else {
            "Master password"
        })
        .label(if pin_mode { "PIN" } else { "Master password" })
        .width(None)
        .invalid(has_error)
        .disabled(fatal_startup)
        .on_edit_opt(|s: &mut AppState| s.locked_mut().map(|l| &mut l.password_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(l) = s.locked_mut() {
                l.error_message = None;
            }
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| {
            if s.locked().is_some_and(|l| l.is_first_run) {
                tx.focus("lock/confirm-password", true);
            } else {
                submit_lock_password(s, tx);
            }
        })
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

    let confirm_input = locked.is_first_run.then(|| {
        TextInput::new(&locked.confirm_password_edit)
            .secure()
            .height(input_height)
            .placeholder("Confirm master password")
            .label("Confirm master password")
            .width(None)
            .invalid(has_error)
            .disabled(fatal_startup)
            .on_edit_opt(|s: &mut AppState| s.locked_mut().map(|l| &mut l.confirm_password_edit))
            .on_change(|s: &mut AppState, _tx| {
                if let Some(l) = s.locked_mut() {
                    l.error_message = None;
                }
            })
            .on_submit(|s: &mut AppState, tx: &mut Tx| submit_lock_password(s, tx))
            .build(k)
            .key("lock/confirm-password")
            .fill(ext.surface_muted)
            .border(1.0, password_border)
            .radius(LOCK_INPUT_RADIUS_PT)
            .w_full()
            .max_w(metrics::LOCK_INPUT_W)
    });

    let unlock_label = if locked.unlocking {
        if locked.is_first_run {
            "Creating Vault..."
        } else {
            "Unlocking..."
        }
    } else if locked.is_first_run {
        "Create Vault"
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
        .disabled(locked.unlocking || fatal_startup)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| submit_lock_password(s, tx))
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
    let bio_help = if !locked.biometric_available {
        #[cfg(target_os = "linux")]
        {
            "Biometric unlock is not available on Linux desktop yet"
        }
        #[cfg(not(target_os = "linux"))]
        {
            "Enroll biometric unlock in Settings -> Security after unlocking"
        }
    } else {
        "Unlock with OS biometrics"
    };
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
        .help(bio_help)
        .disabled(
            !locked.biometric_available || locked.unlocking || locked.is_first_run || fatal_startup,
        )
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.trigger_biometric_unlock(tx))
        .build(k)
        .key("lock/biometric-btn")
        .min_h(alt_btn_min_h)
        .max_w_full();

    let prf_platform_ok = ctap_prompt::is_passkey_prf_supported_on_platform();
    let passkey_enabled = prf_platform_ok
        && locked.passkey_available
        && !locked.unlocking
        && !locked.is_first_run
        && !fatal_startup;
    let passkey_help = if !prf_platform_ok {
        ctap_prompt::passkey_prf_unavailable_reason()
    } else if !locked.passkey_available {
        "Enroll a FIDO2 hardware security key in Settings -> Security"
    } else {
        "Unlock with a FIDO2 CTAP2 hardware security key"
    };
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
        .help(passkey_help)
        .disabled(!passkey_enabled)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.trigger_passkey_unlock(tx))
        .build(k)
        .key("lock/passkey-btn")
        .min_h(alt_btn_min_h)
        .max_w_full();

    let mut secondary_row = row()
        .key("lock/alt-triggers")
        .w_full()
        .max_w(metrics::LOCK_INPUT_W)
        .gap(8.0)
        .flex_wrap()
        .justify_center()
        .items_center()
        .child(biometric_btn)
        .child(passkey_btn);
    if state.pin_unlock_available && !locked.is_first_run {
        // PIN and master password share the field; the password always remains available.
        let toggle_label = if pin_mode {
            "Use master password"
        } else {
            "Use PIN"
        };
        secondary_row = secondary_row.child(
            Button::new(toggle_label)
                .variant(ButtonVariant::Outline)
                .skin_with(move |skin| skin.fill(secondary_fill))
                .control_size(ControlSize::Regular)
                .disabled(locked.unlocking || fatal_startup)
                .press_on_return(true)
                .on_press(|s: &mut AppState, _tx: &mut Tx| {
                    if let Some(l) = s.locked_mut() {
                        l.prefer_password = !l.prefer_password;
                        l.clear_password();
                    }
                })
                .build(k)
                .key("lock/pin-toggle-btn")
                .min_h(alt_btn_min_h)
                .max_w_full(),
        );
    }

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
        .disabled(fatal_startup)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if let Some(l) = s.locked_mut() {
                l.recovery_modal.reset_subtab = LockRecoverySubTab::KitWords;
            }
            s.open_recovery_modal(RecoveryModalMode::ResetLock);
            tx.announce("Opened Recovery Kit dialog", LiveRegion::Polite);
        })
        .build(k)
        .key("lock/recovery-btn")
        .min_h(alt_btn_min_h)
        .mt(2.0)
        .max_w_full();

    let mut card = col()
        .key("lock/card")
        .role("main")
        .label("Unlock Arxiph Vault")
        .w_full()
        .max_w(hero_max_w)
        .px(if compact { 16.0 } else { 24.0 })
        .gap(12.0)
        .items_center()
        .offset(locked.reject_shake_offset, 0.0)
        .offset_motion(Anim::INSTANT)
        .child(header);

    // G03: Fatal worker startup error — never silently fall back to demo mode.
    if let Some(startup_err) = &locked.worker_startup_error {
        card = card
            .child(
                Callout::danger()
                    .title("Vault Engine Unavailable")
                    .description(startup_err.clone())
                    .role("alert")
                    .build(k)
                    .key("lock/startup-error")
                    .w_full()
                    .max_w(metrics::LOCK_INPUT_W),
            )
            .child(
                row()
                    .key("lock/startup-error-actions")
                    .gap(8.0)
                    .items_center()
                    .child(
                        Button::new("Quit Arxiph")
                            .variant(ButtonVariant::Outline)
                            .press_on_return(true)
                            .on_press(|_s: &mut AppState, tx: &mut Tx| tx.quit())
                            .build(k)
                            .key("lock/startup-quit-btn"),
                    ),
            );
    }

    if let Some(method) = unlock_method {
        // Non-password unlock in flight: never mount the master password prompt — show the
        // eclipse unlock reveal until the vault view, a failure or a cancel replaces it.
        card = card.child(build_unlock_stage(state, locked, k, ext, method));
    } else {
        card = card.child(password_input);
        if let Some(confirm) = confirm_input {
            card = card.child(confirm);
        }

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

        card = card.child(unlock_btn);
        if !locked.is_first_run {
            card = card.child(secondary_row);
            if !prf_platform_ok {
                #[cfg(target_os = "windows")]
                {
                    card = card.child(
                        text("Hardware security key PRF unlock is not available on Windows yet.")
                            .key("lock/win-prf-note")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_faint)
                            .wrap()
                            .max_w(metrics::LOCK_INPUT_W),
                    );
                }
            }
            card = card.child(recovery_btn);
        }
    }

    if locked.recovery_modal.confirmed {
        layer.push(
            row()
                .key("lock/toast-overlay")
                .pin(Some(0.0), None, Some(0.0), Some(safe_bottom + 20.0))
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

    let mut root = col()
        .key("lock/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .radial_gradient(
            [0.5, 0.36],
            LOCK_GLOW_RADIUS_PT,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        );
    if safe_top <= 0.0 {
        root = root.child(components::titlebar::titlebar_row(
            "lock/titlebar-drag",
            titlebar_inset,
            Some("Arxiph"),
            None,
            k,
        ));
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
                    .key("lock/viewport")
                    .w_full()
                    .min_h_frac(1.0)
                    .center()
                    .pl(safe_left + 12.0)
                    .pr(safe_right + 12.0)
                    .pt(safe_top + 24.0)
                    .pb(safe_bottom.max(keyboard_inset) + 34.0)
                    .child(card),
            ),
    )
}

/// Eclipse unlock animation: the P2 Diamond Ring mark framed by a Faience progress ring, a
/// rotating corona sweep and a pulsing halo.
///
/// Two clocks drive it (see `LockedState::step_unlock_animation`): the looping phase
/// (`unlock_anim_elapsed`) spins the corona and pulses the halo from the moment the unlock
/// starts until the vault opens or the unlock fails; the reveal (`unlock_anim_progress`) fills
/// the ring and settles the mark once the factor is verified. Under Reduce Motion every transform
/// snaps to the settled pose, the halo/corona are not painted, and only the ring's opacity
/// breathes so the screen still shows the unlock is working.
fn build_unlock_mark_stage(locked: &LockedState, k: &Kit, reduced_motion: bool) -> El {
    use std::f32::consts::{PI, TAU};

    let eased = if reduced_motion {
        1.0
    } else {
        locked.unlock_anim_eased()
    };
    let linear = if reduced_motion {
        1.0
    } else {
        locked.unlock_anim_progress()
    };
    let elapsed = locked.unlock_anim_elapsed();
    // Fade the looping layers in over the first 0.2 s so the stage never pops.
    let fade_in = (elapsed / 0.2).clamp(0.0, 1.0);
    let pulse = (elapsed / crate::state::UNLOCK_PULSE_PERIOD_SECS as f32).fract();
    let ring_d = UNLOCK_RING_SIZE_PT;

    // Halo: one expanding, fading ring per pulse period (ease-out expansion).
    let pulse_eased = 1.0 - (1.0 - pulse) * (1.0 - pulse);
    let halo_scale = 0.78 + 0.42 * pulse_eased;
    let halo_opacity = if reduced_motion {
        0.0
    } else {
        0.5 * (1.0 - pulse) * fade_in
    };
    let halo = el()
        .key("lock/unlock-halo")
        .absolute(0.0, 0.0)
        .w(ring_d)
        .h(ring_d)
        .radius(ring_d * 0.5)
        .border(1.5, k.alpha(k.c.text_accent, 0.55))
        .scale_xy(halo_scale, halo_scale)
        .scale_motion(Anim::INSTANT)
        .opacity(halo_opacity)
        .opacity_motion(Anim::INSTANT)
        .a11y_hidden();

    // Corona: steady spin for the whole unlock, with an extra 3/4 turn and a brightness swell
    // while the reveal plays.
    let sweep_opacity = if reduced_motion {
        0.0
    } else {
        (0.6 + 0.25 * (linear * PI).sin()) * fade_in
    };
    let spin = elapsed / crate::state::UNLOCK_SPIN_PERIOD_SECS as f32;
    let sweep_angle = -1.15 + linear * (TAU * 0.75) + spin.fract() * TAU;
    let corona = el()
        .key("lock/unlock-corona")
        .absolute(0.0, 0.0)
        .w(ring_d)
        .h(ring_d)
        .radius(ring_d * 0.5)
        .fill(Color::TRANSPARENT)
        .conic_gradient(
            [0.5, 0.5],
            0.0,
            [
                (0.0, Color::TRANSPARENT),
                (0.58, Color::TRANSPARENT),
                (0.88, k.alpha(k.c.text_accent, 0.55)),
                (1.0, Color::TRANSPARENT),
            ],
        )
        .rotate(sweep_angle)
        .rotate_motion(Anim::INSTANT)
        .opacity(sweep_opacity.clamp(0.0, 1.0))
        .opacity_motion(Anim::INSTANT)
        .a11y_hidden();

    // Reduce Motion: no travel, only a slow opacity breath on the settled ring.
    let ring_opacity = if reduced_motion {
        0.7 + 0.3 * (pulse * TAU).cos()
    } else {
        1.0
    };
    let ring = ProgressCircle::new(eased)
        .size(ring_d)
        .thickness(3.0)
        .color(k.c.text_accent)
        .track_color(k.c.border_muted)
        .label("Unlocking vault")
        .value_text("Unlocking...")
        .build(k)
        .key("lock/unlock-progress-ring")
        .absolute(0.0, 0.0)
        .opacity(ring_opacity)
        .opacity_motion(Anim::INSTANT);

    let tilt = UNLOCK_MARK_TILT_RAD * (1.0 - eased);
    let mark_scale = 0.86 + 0.14 * eased;
    let mark = brand::mark_l(k.dark, LOCK_BRAND_MARK_PT)
        .key("lock/brand-mark")
        .absolute(UNLOCK_MARK_INSET_PT, UNLOCK_MARK_INSET_PT)
        .rotate(tilt)
        .rotate_motion(Anim::INSTANT)
        .scale_xy(mark_scale, mark_scale)
        .scale_motion(Anim::INSTANT)
        .a11y_hidden();

    col()
        .key("lock/unlock-mark-stage")
        .w(ring_d)
        .h(ring_d)
        .child(halo)
        .child(corona)
        .child(ring)
        .child(mark)
}

/// Status line shown under the unlock reveal for the active non-password path.
fn unlock_status_line(state: &AppState, locked: &LockedState, method: UnlockMethod) -> String {
    if locked.unlock_verified() {
        return "Opening your vault...".to_owned();
    }
    match method {
        UnlockMethod::SecurityKey => match state.desktop.ctap_prompt.as_ref().map(|p| &p.kind) {
            Some(crate::desktop_state::CtapPromptKind::TouchKey { .. }) => {
                "Touch your security key".to_owned()
            }
            Some(crate::desktop_state::CtapPromptKind::EnterPin { .. }) => {
                "Enter your security key PIN".to_owned()
            }
            Some(crate::desktop_state::CtapPromptKind::ChooseAccount { .. }) => {
                "Choose a passkey account".to_owned()
            }
            None => "Verifying your security key...".to_owned(),
        },
        UnlockMethod::Biometric => format!("Confirm with {}...", locked.biometric_label),
        UnlockMethod::RecoveryKey => "Verifying your Recovery Kit...".to_owned(),
        UnlockMethod::Password => "Unlocking...".to_owned(),
    }
}

/// Non-password unlock body: status line, method pill, and the explicit "Use master password
/// instead" escape hatch. The master password prompt itself is not mounted.
fn build_unlock_stage(
    state: &AppState,
    locked: &LockedState,
    k: &Kit,
    ext: &ArxiphExt,
    method: UnlockMethod,
) -> El {
    let (icon, pill_label) = match method {
        UnlockMethod::SecurityKey => (&icons::raw::KEY_ROUND, "Security key"),
        UnlockMethod::Biometric => (
            &icons::raw::FINGERPRINT_PATTERN,
            locked.biometric_label.as_str(),
        ),
        UnlockMethod::RecoveryKey => (&icons::raw::SHIELD_CHECK, "Recovery Kit"),
        UnlockMethod::Password => (&icons::raw::LOCK, "Master password"),
    };
    let status_line = unlock_status_line(state, locked, method);
    let alt_min_h = if k.touch_controls() {
        metrics::TOUCH_TARGET_MIN
    } else {
        0.0
    };

    col()
        .key("lock/unlock-stage")
        .role("status")
        .live_region(LiveRegion::Polite)
        .label(format!("Unlocking vault with {pill_label}"))
        .w_full()
        .max_w(metrics::LOCK_INPUT_W)
        .items_center()
        .gap(12.0)
        .child(
            row()
                .key("lock/unlock-status-row")
                .w_full()
                .justify_center()
                .child(
                    text(status_line)
                        .key("lock/unlock-status")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .max_w_full(),
                ),
        )
        .child(
            components::status_pill(
                "lock/unlock-method-pill",
                pill_label.to_owned(),
                Some(icon),
                PillTone::Accent,
                k,
                ext,
            )
            .max_w_full(),
        )
        .child(
            Button::new("Use master password instead")
                .variant(ButtonVariant::GhostFaint)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.use_password_instead(tx))
                .build(k)
                .key("lock/use-password-btn")
                .min_h(alt_min_h)
                .max_w_full(),
        )
}

fn build_recovery_dialog(locked: &LockedState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
    let modal = &locked.recovery_modal;
    let is_onboarding = modal.mode == RecoveryModalMode::OnboardingConfirm;
    let subtab = current_reset_subtab(locked);

    let mode_tabs = row()
        .key("recovery/mode-tabs")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .child(
            Button::new("Recovery Kit")
                .variant(
                    if !is_onboarding && subtab == LockRecoverySubTab::KitWords {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(l) = s.locked_mut() {
                        l.recovery_modal.reset_subtab = LockRecoverySubTab::KitWords;
                    }
                    s.open_recovery_modal(RecoveryModalMode::ResetLock);
                })
                .build(k)
                .key("recovery/tab-reset"),
        )
        .child(
            Button::new("Restore Backup")
                .variant(
                    if !is_onboarding && subtab == LockRecoverySubTab::BackupFile {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(l) = s.locked_mut() {
                        l.recovery_modal.reset_subtab = LockRecoverySubTab::BackupFile;
                    }
                    s.open_recovery_modal(RecoveryModalMode::ResetLock);
                })
                .build(k)
                .key("recovery/tab-backup"),
        )
        .child(
            Button::new("Approve via QR")
                .variant(
                    if !is_onboarding && subtab == LockRecoverySubTab::QrApprove {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    },
                )
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(l) = s.locked_mut() {
                        l.recovery_modal.reset_subtab = LockRecoverySubTab::QrApprove;
                    }
                    s.open_recovery_modal(RecoveryModalMode::ResetLock);
                })
                .build(k)
                .key("recovery/tab-qr"),
        )
        .child(
            Button::new("3-Word Confirm")
                .variant(if is_onboarding {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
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
                .title("Recovery Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("recovery/error"),
        );
    }

    let mut show_primary_submit = true;
    let mut submit_text = "Reset Lock & Unlock";

    if is_onboarding {
        submit_text = "Confirm Recovery Kit";
        if let Some(artifact) = &modal.artifact {
            let positions = artifact.confirmation_positions;
            let pdf_bytes = Zeroizing::new(artifact.pdf_bytes.clone());
            let qr_el = QrMatrix::encode_secret(&artifact.qr_text, ErrorCorrection::Medium)
                .ok()
                .map(|matrix| {
                    totp_well::qr_canvas(&matrix, 168.0, "Private Base Recovery Kit QR code", k)
                });

            let mut well_builder = components::field_card("recovery/words-well")
                .well()
                .gap(8.0)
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
                            row()
                                .key("recovery/kit-actions")
                                .gap(6.0)
                                .items_center()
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
                                )
                                .child(
                                    Button::new("Save PDF")
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .icon(&icons::raw::DOWNLOAD)
                                        .disabled(pdf_bytes.is_empty())
                                        .press_on_return(true)
                                        .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                            let bytes_to_save = pdf_bytes.clone();
                                            let mut opts = FileDialogOptions::new()
                                                .add_to_recent(false)
                                                .filter("PDF Document", &["pdf"]);
                                            opts.title = "Save Arxiph Recovery Kit PDF".into();
                                            opts.file_name =
                                                Some("arxiph-recovery-kit.pdf".into());
                                            tx.save_file(
                                                opts,
                                                move |s: &mut AppState, res, tx: &mut Tx| {
                                                    match res {
                                                        Ok(Some(dest)) => {
                                                            if let Some(worker) = &s.worker {
                                                                let _ = worker.send(
                                                                    WorkerCommand::WritePrivateFile {
                                                                        dest_path: dest,
                                                                        bytes: bytes_to_save.clone(),
                                                                        label: "Recovery Kit PDF".to_owned(),
                                                                    },
                                                                );
                                                                tx.announce(
                                                                    "Saving Recovery Kit PDF...",
                                                                    LiveRegion::Polite,
                                                                );
                                                            } else if let Some(l) = s.locked_mut() {
                                                                l.recovery_modal.error_message = Some(
                                                                    "Vault worker is not running; cannot save Recovery Kit PDF."
                                                                        .to_owned(),
                                                                );
                                                            }
                                                        }
                                                        Ok(None) => {}
                                                        Err(err) => {
                                                            if let Some(l) = s.locked_mut() {
                                                                l.recovery_modal.error_message =
                                                                    Some(err.to_string());
                                                            }
                                                        }
                                                    }
                                                },
                                            );
                                        })
                                        .build(k)
                                        .key("recovery/save-pdf-btn"),
                                ),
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

            if let Some(qr) = qr_el {
                well_builder = well_builder.child(
                    row()
                        .key("recovery/qr-center")
                        .w_full()
                        .justify_center()
                        .pt(4.0)
                        .child(qr),
                );
            }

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
                .child(well_builder.build(k, ext))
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
    } else {
        match subtab {
            LockRecoverySubTab::KitWords => {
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
            LockRecoverySubTab::BackupFile => {
                submit_text = "Restore Backup & Unlock";
                let picked_label = locked
                    .backup_restore_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "No backup file chosen yet".to_owned());

                body = body
                    .child(
                        Callout::info()
                            .title("Portable Backup Scope (v1)")
                            .description(PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING)
                            .build(k)
                            .key("recovery/backup-v1-note"),
                    )
                    .child(
                        components::field_card("recovery/backup-file-card")
                            .gap(8.0)
                            .child(
                                row()
                                    .key("recovery/backup-pick-row")
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(8.0)
                                    .child(
                                        text(picked_label)
                                            .key("recovery/backup-path")
                                            .font(ext.secret_mono)
                                            .color(k.c.text_muted)
                                            .truncate()
                                            .grow(1.0)
                                            .min_w(0.0),
                                    )
                                    .child(
                                        Button::new("Choose .privatebase-backup")
                                            .variant(ButtonVariant::Outline)
                                            .control_size(ControlSize::Small)
                                            .icon(&icons::raw::UPLOAD)
                                            .press_on_return(true)
                                            .on_press(|_s: &mut AppState, tx: &mut Tx| {
                                                let mut opts = FileDialogOptions::new()
                                                    .add_to_recent(false)
                                                    .filter(
                                                        "Private Base Backup",
                                                        &["privatebase-backup"],
                                                    );
                                                opts.title =
                                                    "Select Private Base Backup File".into();
                                                tx.open_file(
                                                    opts,
                                                    |s: &mut AppState, res, tx: &mut Tx| match res {
                                                        Ok(Some(path)) => {
                                                            if let Some(l) = s.locked_mut() {
                                                                l.backup_restore_path = Some(path);
                                                                l.recovery_modal.error_message =
                                                                    None;
                                                            }
                                                            tx.announce(
                                                                "Backup file selected",
                                                                LiveRegion::Polite,
                                                            );
                                                        }
                                                        Ok(None) => {}
                                                        Err(err) => {
                                                            if let Some(l) = s.locked_mut() {
                                                                l.recovery_modal.error_message =
                                                                    Some(err.to_string());
                                                            }
                                                        }
                                                    },
                                                );
                                            })
                                            .build(k)
                                            .key("recovery/backup-pick-btn"),
                                    ),
                            )
                            .build(k, ext),
                    )
                    .child(
                        Field::new()
                            .label("24-word Recovery Phrase (Authorizing Backup)")
                            .control(
                                TextArea::new(&modal.reset_words_edit)
                                    .secure()
                                    .rows(3)
                                    .width(None)
                                    .label("24-word Recovery Phrase")
                                    .placeholder("word1 word2 word3 ... word24")
                                    .return_inserts_newline(false)
                                    .on_edit_opt(|s: &mut AppState| {
                                        s.locked_mut()
                                            .map(|l| &mut l.recovery_modal.reset_words_edit)
                                    })
                                    .build(k)
                                    .key("recovery/backup-words-input"),
                            )
                            .build(k)
                            .key("recovery/backup-words-field"),
                    );
            }
            LockRecoverySubTab::QrApprove => {
                show_primary_submit = false;
                if let Some(uri) = &locked.qr_approval_request_uri {
                    let qr_view = QrMatrix::encode_str(uri, ErrorCorrection::Medium)
                        .ok()
                        .map(|m| totp_well::qr_canvas(&m, 200.0, "Device QR recovery request", k));
                    let sas_display = locked
                        .qr_approval_sas_words
                        .as_ref()
                        .map(|w| w.join(" · "))
                        .unwrap_or_else(|| "Awaiting SAS verification words...".to_owned());
                    let uri_copy = uri.clone();

                    let mut qr_card = components::field_card("recovery/qr-card")
                        .well()
                        .gap(10.0)
                        .child(
                            text("Scan or copy this code on an existing unlocked Arxiph device (Settings -> Security -> Recovery Center -> Approve New Device).")
                                .key("recovery/qr-help")
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        );
                    if let Some(qr) = qr_view {
                        qr_card = qr_card.child(
                            row()
                                .key("recovery/qr-wrap")
                                .w_full()
                                .justify_center()
                                .child(qr),
                        );
                    }
                    qr_card = qr_card
                        .child(
                            col()
                                .key("recovery/qr-sas-box")
                                .w_full()
                                .items_center()
                                .gap(4.0)
                                .child(
                                    text("4-WORD VERIFICATION CODE (SAS)")
                                        .key("recovery/qr-sas-label")
                                        .font(ext.section_label)
                                        .color(k.c.text_faint),
                                )
                                .child(
                                    text(sas_display)
                                        .key("recovery/qr-sas-words")
                                        .font(ext.generator_mono)
                                        .color(k.c.text_accent),
                                ),
                        )
                        .child(
                            row()
                                .key("recovery/qr-copy-row")
                                .w_full()
                                .justify_center()
                                .child(
                                    Button::new("Copy Request Code")
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .icon(&icons::raw::COPY)
                                        .press_on_return(true)
                                        .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                            tx.copy(uri_copy.clone());
                                            tx.announce(
                                                "Copied QR recovery request code",
                                                LiveRegion::Polite,
                                            );
                                        })
                                        .build(k)
                                        .key("recovery/qr-copy-btn"),
                                ),
                        );
                    body = body.child(qr_card.build(k, ext));
                } else {
                    body = body
                        .child(
                            text("Approve this device from another signed-in Arxiph device without typing your 24-word phrase. Both devices verify a 4-word SAS code over an encrypted channel.")
                                .key("recovery/qr-intro")
                                .font(k.ty.ui)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        )
                        .child(
                            Button::new("Generate Approval QR Code")
                                .variant(ButtonVariant::Contrast)
                                .icon(&icons::raw::QR_CODE)
                                .press_on_return(true)
                                .on_press(|s: &mut AppState, tx: &mut Tx| {
                                    if let Some(worker) = &s.worker {
                                        let _ = worker.send(WorkerCommand::StartQrRecoveryRequest);
                                        tx.announce(
                                            "Generating device QR recovery request",
                                            LiveRegion::Polite,
                                        );
                                    } else if let Some(l) = s.locked_mut() {
                                        l.recovery_modal.error_message = Some(
                                            "Vault worker is not running; cannot start QR device recovery."
                                                .to_owned(),
                                        );
                                    }
                                })
                                .build(k)
                                .key("recovery/qr-start-btn"),
                        );
                }
            }
        }
    }

    let mut footer = row()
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
        );

    if show_primary_submit {
        footer = footer.child(
            Button::new(submit_text)
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if !is_onboarding && subtab == LockRecoverySubTab::BackupFile {
                        submit_backup_restore(s, tx);
                    } else {
                        s.submit_recovery_modal(tx);
                    }
                })
                .build(k)
                .key("recovery/submit-btn"),
        );
    }

    Dialog::new("lock/recovery-dialog", "Private Base Recovery Kit")
        .content_key("lock/recovery-dialog")
        .description("Zero-knowledge offline vault recovery, backup restore, and QR approval.")
        .open(true)
        .width(560.0)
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

fn submit_backup_restore(state: &mut AppState, tx: &mut Tx) {
    let Some(locked) = state.locked_mut() else {
        return;
    };
    let Some(backup_path) = locked.backup_restore_path.clone() else {
        locked.recovery_modal.error_message =
            Some("Choose a .privatebase-backup file first.".to_owned());
        return;
    };
    let raw_words = locked
        .recovery_modal
        .reset_words_edit
        .text
        .trim()
        .to_owned();
    if raw_words.is_empty() {
        locked.recovery_modal.error_message =
            Some("Enter your 24-word Recovery Kit phrase to decrypt the backup.".to_owned());
        return;
    }
    locked
        .recovery_modal
        .reset_words_edit
        .replace_text(String::new());
    locked.recovery_modal.error_message = None;
    let kit_words = secret_string(raw_words);

    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::RestoreFromBackupFile {
            backup_path,
            kit_words,
        });
        tx.announce(
            "Restoring encrypted Private Base backup",
            LiveRegion::Polite,
        );
    } else if let Some(l) = state.locked_mut() {
        l.recovery_modal.error_message =
            Some("Vault worker is not running; cannot restore backup.".to_owned());
    }
}
