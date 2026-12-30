// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop security policy: system-idle auto-lock (`rune::system_idle_time` polled at most once
//! every 5 seconds via `WakeKey`), power/screen-lock handling, OS screen-capture protection
//! reporting, concealed clipboard auto-clear countdown toast (`Tx::copy_secret`), and the
//! Desktop Security & Shortcuts settings modal.

use std::time::Duration;

use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, LiveRegion, Tx, WakeKey, col, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Progress,
    ShortcutRecorder, Switch,
};

use crate::desktop::shortcuts;
use crate::desktop_state::{
    CaptureProtectionSupport, ClipboardCountdownState, DEFAULT_LOCK_SHORTCUT,
    DEFAULT_QUICK_ACCESS_SHORTCUT, DesktopCommand,
};
use crate::state::AppState;
use crate::worker::WorkerCommand;

/// Keyed timer wake for system-idle auto-lock checks (polled at most once every 5 seconds).
pub const IDLE_POLL_WAKE_KEY: WakeKey = WakeKey::new(0x4250_0001);

/// Keyed timer wake for concealed clipboard countdown toast updates (1 Hz while active).
pub const CLIPBOARD_COUNTDOWN_WAKE_KEY: WakeKey = WakeKey::new(0x4250_0002);

/// Minimum interval between system-idle queries while unlocked (5 seconds; never 120 Hz).
pub const IDLE_POLL_INTERVAL_SECS: f64 = 5.0;

/// Selectable auto-lock idle timeout presets in seconds.
pub const AUTO_LOCK_PRESETS_SECS: &[u64] = &[60, 300, 900, 1_800, 3_600];

/// Cancel any armed desktop auto-lock or clipboard countdown wakes.
pub fn cancel_desktop_wakes(tx: &mut Tx) {
    tx.cancel_wake(IDLE_POLL_WAKE_KEY);
    tx.cancel_wake(CLIPBOARD_COUNTDOWN_WAKE_KEY);
}

/// Open the Desktop Security & Shortcuts settings modal.
pub fn open_settings_modal(state: &mut AppState) {
    state.desktop.security.settings_modal_open = true;
}

/// Close the Desktop Security & Shortcuts settings modal.
pub fn close_settings_modal(state: &mut AppState) {
    state.desktop.security.settings_modal_open = false;
}

/// Copy `value` to the OS clipboard using Rune's concealed, auto-clearing `Tx::copy_secret` and
/// start a visible countdown toast in `state.desktop.clipboard_countdown`.
pub fn copy_secret_with_countdown(
    state: &mut AppState,
    label: &str,
    value: &str,
    clear_after_secs: u64,
    tx: &mut Tx,
) {
    let secs = clear_after_secs.max(1);
    let _ = tx.copy_secret(value, Duration::from_secs(secs));
    state.desktop.clipboard_countdown =
        Some(ClipboardCountdownState::new(label, state.clock, secs));
    if !rune::is_headless() {
        tx.wake_after_key(CLIPBOARD_COUNTDOWN_WAKE_KEY, Duration::from_secs(1));
    }
    tx.announce(
        format!("{label} copied; clipboard clears in {secs} seconds"),
        LiveRegion::Polite,
    );
}

/// Immediately clear any secret copied by BasePass and dismiss the countdown toast.
pub fn clear_clipboard_now(state: &mut AppState, tx: &mut Tx) {
    tx.clear_secret_clipboard();
    state.desktop.clipboard_countdown = None;
    tx.cancel_wake(CLIPBOARD_COUNTDOWN_WAKE_KEY);
    tx.announce("Clipboard cleared", LiveRegion::Polite);
}

/// Poll desktop auto-lock idle threshold and concealed clipboard countdown from `AppState::poll`.
///
/// Zero-idle-CPU contract:
/// - Queries `rune::system_idle_time()` at most once every 5 seconds while unlocked and live
///   (never returns `true` unless the vault actually locks or the clipboard countdown changes /
///   expires).
/// - In headless / workerless scenes (`state.worker.is_none() || rune::is_headless()`), skips live
///   OS HID idle polling so deterministic headless snapshots and unit tests never flake on idle
///   build machines.
pub fn poll_auto_lock_and_clipboard(
    state: &mut AppState,
    prev_clock: f64,
    now: f64,
    tx: &mut Tx,
) -> bool {
    let os_idle = if state.worker.is_some() && !rune::is_headless() {
        rune::system_idle_time()
    } else {
        None
    };
    poll_auto_lock_and_clipboard_with_idle(state, prev_clock, now, os_idle, tx)
}

/// Deterministic testable core of [`poll_auto_lock_and_clipboard`] accepting explicit `prev_clock`
/// and `system_idle` readings so unit tests can assert exact idle-lock and clipboard-expiry
/// semantics without OS timers or HID hooks.
pub fn poll_auto_lock_and_clipboard_with_idle(
    state: &mut AppState,
    prev_clock: f64,
    now: f64,
    system_idle: Option<Duration>,
    tx: &mut Tx,
) -> bool {
    let mut changed = false;

    // 1. Check concealed clipboard auto-clear countdown.
    if let Some(cd) = &state.desktop.clipboard_countdown {
        if cd.is_expired(now) {
            state.desktop.clipboard_countdown = None;
            tx.clear_secret_clipboard();
            tx.cancel_wake(CLIPBOARD_COUNTDOWN_WAKE_KEY);
            tx.announce("Secret clipboard cleared", LiveRegion::Polite);
            changed = true;
        } else {
            if cd.remaining_secs(prev_clock) != cd.remaining_secs(now) {
                changed = true;
            }
            if !rune::is_headless() {
                tx.wake_after_key(CLIPBOARD_COUNTDOWN_WAKE_KEY, Duration::from_secs(1));
            }
        }
    }

    // 2. Check OS idle auto-lock at most once every 5 seconds while unlocked.
    if state.session.is_unlocked()
        && state.desktop.security.auto_lock_enabled
        && state.desktop.security.auto_lock_idle_secs > 0
    {
        let elapsed_since_poll = now - state.desktop.security.last_idle_poll_at;
        let should_check = elapsed_since_poll >= IDLE_POLL_INTERVAL_SECS
            || (state.desktop.security.last_idle_poll_at == 0.0 && system_idle.is_some());

        if should_check {
            state.desktop.security.last_idle_poll_at = now;
            if let Some(idle) = system_idle
                && idle >= state.desktop.security.idle_threshold()
            {
                state.lock(tx);
                return true;
            }
            if !rune::is_headless() && state.worker.is_some() {
                tx.wake_after_key(IDLE_POLL_WAKE_KEY, Duration::from_secs(5));
            }
        }
    }

    changed
}

/// Render the Desktop Security & Shortcuts modal (`"desktop/security-dialog"`) into `layer`.
pub fn settings_modal_view(state: &AppState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) {
    let sec = &state.desktop.security;
    let sc = &state.desktop.shortcuts;

    // 1. Auto-lock idle & power policy section
    let mut presets_row = row()
        .key("desktop/idle-presets")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for &secs in AUTO_LOCK_PRESETS_SECS {
        let active = sec.auto_lock_idle_secs == secs;
        let label = format_idle_preset(secs);
        presets_row = presets_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .disabled(!sec.auto_lock_enabled)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    s.desktop.security.auto_lock_idle_secs = secs;
                })
                .build(k)
                .key(format!("desktop/idle-preset/{secs}")),
        );
    }

    let auto_lock_section = col()
        .key("desktop/section-autolock")
        .w_full()
        .gap(10.0)
        .child(section_heading(
            "Auto-Lock & Session Protection",
            &icons::raw::CLOCK,
            k,
        ))
        .child(
            Switch::new(sec.auto_lock_enabled)
                .label("Auto-lock vault after system inactivity")
                .on_toggle(|s: &mut AppState| {
                    s.desktop.security.auto_lock_enabled = !s.desktop.security.auto_lock_enabled;
                })
                .build(k)
                .key("desktop/auto-lock-switch"),
        )
        .child(presets_row)
        .child(
            Switch::new(sec.lock_on_sleep)
                .label("Lock immediately on system sleep")
                .on_toggle(|s: &mut AppState| {
                    s.desktop.security.lock_on_sleep = !s.desktop.security.lock_on_sleep;
                })
                .build(k)
                .key("desktop/lock-sleep-switch"),
        )
        .child(
            Switch::new(sec.lock_on_screen_lock)
                .label("Lock immediately when screen locks or session switches")
                .on_toggle(|s: &mut AppState| {
                    s.desktop.security.lock_on_screen_lock =
                        !s.desktop.security.lock_on_screen_lock;
                })
                .build(k)
                .key("desktop/lock-screen-switch"),
        );

    // 2. Screen-capture protection section (honest OS support reporting, WCAG 1.4.1 icon + text)
    let capture_supported = sec.capture_support == CaptureProtectionSupport::Supported;
    let capture_badge = Badge::new(sec.capture_support.badge_label())
        .variant(if capture_supported {
            BadgeVariant::Success
        } else {
            BadgeVariant::Warning
        })
        .icon(if capture_supported {
            &icons::raw::SHIELD_CHECK
        } else {
            &icons::raw::TRIANGLE_ALERT
        })
        .build(k)
        .key("desktop/capture-support-badge");

    let mut capture_section = col()
        .key("desktop/section-capture")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .key("desktop/capture-header")
                .w_full()
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(section_heading(
                    "Screen-Capture Protection",
                    &icons::raw::MONITOR,
                    k,
                ))
                .child(capture_badge),
        )
        .child(
            Switch::new(sec.exclude_from_capture && capture_supported)
                .label("Exclude BasePass window from screenshots and screen sharing")
                .disabled(!capture_supported)
                .on_toggle(|s: &mut AppState| {
                    if s.desktop.security.capture_support == CaptureProtectionSupport::Supported {
                        s.desktop.security.exclude_from_capture =
                            !s.desktop.security.exclude_from_capture;
                    }
                })
                .build(k)
                .key("desktop/capture-switch"),
        );

    if !capture_supported {
        capture_section = capture_section.child(
            Callout::warning()
                .title("Linux Compositor Limitation")
                .description(sec.capture_support.explanation())
                .build(k)
                .key("desktop/capture-linux-callout"),
        );
    } else {
        capture_section = capture_section.child(
            text(sec.capture_support.explanation())
                .key("desktop/capture-help")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    // 3. Global keyboard shortcuts section (`rune_kit_core::ShortcutRecorder`)
    let quick_recorder = ShortcutRecorder::new(
        "desktop/shortcut-quick-access",
        &sc.quick_access_recorder,
        |s: &mut AppState| &mut s.desktop.shortcuts.quick_access_recorder,
    )
    .label("Quick Access global shortcut")
    .width(210.0)
    .on_change(|s: &mut AppState, proposed, _tx| {
        let validated =
            shortcuts::validate_shortcut_change(&s.desktop.shortcuts.lock_accelerator, proposed)?;
        s.desktop.shortcuts.quick_access_accelerator =
            validated.unwrap_or_else(|| DEFAULT_QUICK_ACCESS_SHORTCUT.to_owned());
        Ok(())
    })
    .build(k);

    let lock_recorder = ShortcutRecorder::new(
        "desktop/shortcut-lock",
        &sc.lock_recorder,
        |s: &mut AppState| &mut s.desktop.shortcuts.lock_recorder,
    )
    .label("Lock Vault global shortcut")
    .width(210.0)
    .on_change(|s: &mut AppState, proposed, _tx| {
        let validated = shortcuts::validate_shortcut_change(
            &s.desktop.shortcuts.quick_access_accelerator,
            proposed,
        )?;
        s.desktop.shortcuts.lock_accelerator =
            validated.unwrap_or_else(|| DEFAULT_LOCK_SHORTCUT.to_owned());
        Ok(())
    })
    .build(k);

    let shortcuts_section = col()
        .key("desktop/section-shortcuts")
        .w_full()
        .gap(10.0)
        .child(section_heading(
            "Global Shortcuts",
            &icons::raw::SPARKLES,
            k,
        ))
        .child(shortcut_row(
            "desktop/shortcut-row-quick",
            "Quick Access Overlay",
            &sc.quick_access_accelerator,
            quick_recorder,
            k,
        ))
        .child(shortcut_row(
            "desktop/shortcut-row-lock",
            "Lock Vault Immediately",
            &sc.lock_accelerator,
            lock_recorder,
            k,
        ));

    // 4. Local IPC & System Tray status section
    let ipc_listening = state.desktop.ipc_listening;
    let ipc_badge = Badge::new(if ipc_listening {
        "IPC Listening (X-Wing)"
    } else {
        "IPC Stopped"
    })
    .variant(if ipc_listening {
        BadgeVariant::Success
    } else {
        BadgeVariant::Subtle
    })
    .icon(if ipc_listening {
        &icons::raw::SHIELD_CHECK
    } else {
        &icons::raw::WIFI_OFF
    })
    .build(k)
    .key("desktop/ipc-status-badge");

    let (tray_label, tray_variant, tray_icon) = match state.desktop.tray_host_shown {
        Some(true) => (
            "Tray Active",
            BadgeVariant::Success,
            &icons::raw::CIRCLE_CHECK,
        ),
        Some(false) => (
            "No Tray Host",
            BadgeVariant::Warning,
            &icons::raw::TRIANGLE_ALERT,
        ),
        None => ("Tray Pending", BadgeVariant::Subtle, &icons::raw::INFO),
    };
    let tray_badge = Badge::new(tray_label)
        .variant(tray_variant)
        .icon(tray_icon)
        .build(k)
        .key("desktop/tray-status-badge");

    let ipc_toggle_btn = Button::new(if ipc_listening {
        "Stop IPC"
    } else {
        "Start IPC"
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .press_on_return(true)
    .on_press(move |s: &mut AppState| {
        let cmd = if s.desktop.ipc_listening {
            DesktopCommand::StopIpcServer
        } else {
            DesktopCommand::StartIpcServer
        };
        if let Some(worker) = &s.worker {
            let _ = worker.send(WorkerCommand::Desktop(cmd));
        } else {
            s.desktop.ipc_listening = !s.desktop.ipc_listening;
        }
    })
    .build(k)
    .key("desktop/ipc-toggle-btn");

    let runtime_section = col()
        .key("desktop/section-runtime")
        .w_full()
        .gap(8.0)
        .child(section_heading(
            "Local IPC & System Tray",
            &icons::raw::TERMINAL,
            k,
        ))
        .child(
            row()
                .key("desktop/runtime-badges")
                .w_full()
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(
                    row()
                        .key("desktop/runtime-badge-group")
                        .gap(6.0)
                        .items_center()
                        .child(ipc_badge)
                        .child(tray_badge),
                )
                .child(ipc_toggle_btn),
        );

    let body = col()
        .key("desktop/security-body")
        .w_full()
        .gap(14.0)
        .child(auto_lock_section)
        .child(Divider::horizontal().build(k).key("desktop/div-1"))
        .child(capture_section)
        .child(Divider::horizontal().build(k).key("desktop/div-2"))
        .child(shortcuts_section)
        .child(Divider::horizontal().build(k).key("desktop/div-3"))
        .child(runtime_section);

    let footer = row()
        .key("desktop/security-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Done")
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(|s: &mut AppState| close_settings_modal(s))
                .build(k)
                .key("desktop/security-done-btn"),
        );

    let _ = ext; // reserved for specular rim styling if needed
    Dialog::new("desktop/security-dialog", "Desktop Security & Shortcuts")
        .content_key("desktop/security-dialog")
        .description("Configure auto-lock, screen-capture protection, global shortcuts, and local X-Wing IPC.")
        .open(true)
        .width(560.0)
        .height(580.0)
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(footer)
        .on_close(|s: &mut AppState| close_settings_modal(s))
        .build(k, layer);
}

/// Render the active concealed clipboard countdown toast (`"desktop/clipboard-toast"`) into
/// `layer`.
pub fn clipboard_countdown_toast(
    state: &AppState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) {
    let Some(cd) = &state.desktop.clipboard_countdown else {
        return;
    };
    let remaining = cd.remaining_secs(state.clock);
    let progress = cd.progress(state.clock);
    let urgent = remaining <= 5;

    let card = col()
        .key("desktop/clipboard-toast")
        .role("status")
        .w(320.0)
        .max_w(340.0)
        .px(14.0)
        .py(10.0)
        .gap(8.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_strong)
        .child(
            row()
                .key("desktop/clipboard-toast-head")
                .w_full()
                .gap(8.0)
                .items_center()
                .justify_between()
                .child(
                    row()
                        .key("desktop/clipboard-toast-info")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(8.0)
                        .items_center()
                        .child(
                            icons::clipboard_check(
                                16.0,
                                if urgent {
                                    ext.totp_urgent
                                } else {
                                    k.c.icon_accent
                                },
                            )
                            .key("desktop/clipboard-toast-icon"),
                        )
                        .child(
                            col()
                                .key("desktop/clipboard-toast-copy")
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(1.0)
                                .child(
                                    text(format!("Copied: {}", cd.label))
                                        .key("desktop/clipboard-toast-label")
                                        .font(k.ty.ui_compact)
                                        .color(k.c.text_strong)
                                        .truncate()
                                        .w_full(),
                                )
                                .child(
                                    text(format!("Concealed clipboard clears in {remaining}s"))
                                        .key("desktop/clipboard-toast-timer")
                                        .font(k.ty.text_xsmall)
                                        .color(if urgent {
                                            ext.totp_urgent
                                        } else {
                                            k.c.text_muted
                                        })
                                        .truncate()
                                        .w_full(),
                                ),
                        ),
                )
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| clear_clipboard_now(s, tx))
                        .build(k)
                        .key("desktop/clipboard-clear-btn"),
                ),
        )
        .child(
            Progress::new(Some(progress))
                .height(4.0)
                .color(if urgent {
                    ext.totp_urgent
                } else {
                    k.c.bg_accent
                })
                .track_color(k.c.layer_03)
                .build(k)
                .key("desktop/clipboard-toast-progress"),
        );

    layer.push(
        row()
            .key("desktop/clipboard-toast-overlay")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .items_end()
            .justify_end()
            .padding(20.0)
            .child(card),
    );
}

fn section_heading(title: &str, glyph: &'static rune::Icon, k: &Kit) -> El {
    row()
        .key(format!("desktop/heading/{title}"))
        .gap(6.0)
        .items_center()
        .child(icons::render(glyph, 15.0, k.c.icon_accent).key("icon"))
        .child(
            text(title)
                .key("label")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong),
        )
}

fn shortcut_row(key: &str, title: &str, accel_hint: &str, recorder: El, k: &Kit) -> El {
    row()
        .key(key)
        .w_full()
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title)
                        .key("title")
                        .font(k.ty.ui_compact)
                        .color(k.c.text_base)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(accel_hint)
                        .key("hint")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(recorder)
}

fn format_idle_preset(secs: u64) -> String {
    let mins = secs / 60;
    if mins == 1 {
        "1 min".to_owned()
    } else if mins >= 60 {
        format!("{} hr", mins / 60)
    } else {
        format!("{mins} min")
    }
}
