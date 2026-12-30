// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unified Settings & About view (Wave 8 Lane `UI-2E`, Contract §5.7, Owner Rulings #1, #4, #5).
//!
//! Organizes application preferences into four accessible tab sections:
//! - [`SettingsSection::Appearance`]: System / Dark / Light segmented theme switch (defaulting to
//!   OS appearance per Ruling #5) plus live OS display & accessibility indicators.
//! - [`SettingsSection::Security`]: Auto-lock policy, concealed clipboard duration, honest OS
//!   screen-capture protection reporting (`desktop/capture-support-badge`), global shortcut
//!   recorders, and local X-Wing IPC / OpenSSH agent status.
//! - [`SettingsSection::ImportExport`]: Direct embedded vault import & export wizard (Ruling #1).
//! - [`SettingsSection::About`]: P2 Diamond Ring brand mark, version, zero-server Private Base
//!   architecture summary, and full post-quantum cryptography breakdown (Ruling #4).

use std::borrow::Cow;

use basepass_theme::{BasePassExt, Kit, brand, icons, metrics};
use rune::{El, LiveRegion, ScrollSpec, Tx, col, el, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, SegmentedControl, ShortcutRecorder, Switch,
};

use crate::desktop::security::{AUTO_LOCK_PRESETS_SECS, clear_clipboard_now, format_idle_preset};
use crate::desktop::shortcuts;
use crate::desktop_state::{
    CaptureProtectionSupport, DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT, DesktopCommand,
};
use crate::state::{
    AppState, SECRET_CLIPBOARD_CLEAR_SECS, SettingsSection, ThemePreference, ZeroizingVaultState,
};
use crate::views::components::{PillTone, drag_strip, field_card, field_row, status_pill};
use crate::worker::WorkerCommand;

/// Ordered tab labels matching [`SettingsSection`] variants (`Appearance`, `Security`,
/// `Import & Export`, `About`).
const SETTINGS_TAB_LABELS: [&str; 4] = ["Appearance", "Security", "Import & Export", "About"];

/// Compact phone tab labels sized to fit `320..390 pt` viewports without clipping `"About"`.
const SETTINGS_TAB_LABELS_COMPACT: [&str; 4] = ["Theme", "Security", "Import", "About"];

/// Ordered theme segmented-control labels matching [`ThemePreference::ALL`].
const THEME_LABELS: [&str; 3] = ["System", "Dark", "Light"];

/// Maximum readable content width for Settings cards on wide desktop viewports.
const DESKTOP_SETTINGS_MAX_W: f32 = 720.0;

/// Width of the right-hand Export Vault panel when `SettingsSection::ImportExport` is active on
/// desktop viewports.
const DESKTOP_EXPORT_PANEL_W: f32 = 340.0;

/// Render the desktop Settings & About main view (Seam W8-S3 frozen signature).
///
/// Mounts a `38 pt` window-drag strip (`"settings/titlebar-drag"`), section tabs
/// (`"settings/tabs"`), and the active [`SettingsSection`] panel.
#[must_use]
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    settings_shell(state, unlocked, false, k, ext, layer)
}

/// Render the Compact (`< 640 pt`) phone Settings & About view (Seam W8-S3 frozen signature).
///
/// Enforces `>= 44 pt` touch targets via [`Kit::with_touch_controls`], stacks [`FieldRow`]
/// labels above controls to avoid horizontal cramping at `320..390 pt` widths, and omits the
/// desktop `38 pt` drag strip (the phone topbar clears safe areas and `titlebar_inset`).
#[must_use]
pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let ck: Cow<'_, Kit> = if k.touch_controls() {
        Cow::Borrowed(k)
    } else {
        Cow::Owned(k.with_touch_controls(true))
    };
    settings_shell(state, unlocked, true, &ck, ext, layer)
}

fn settings_shell(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let active = state.settings_section();
    let border = hairline_border(k);

    let tab_labels = if compact {
        &SETTINGS_TAB_LABELS_COMPACT
    } else {
        &SETTINGS_TAB_LABELS
    };
    let mut tabs_builder = SegmentedControl::new(tab_labels, Some(settings_section_index(active)))
        .key("settings/tabs")
        .label("Settings sections")
        .as_tabs()
        .controls(0, "settings/panel")
        .controls(1, "settings/panel")
        .controls(2, "settings/panel")
        .controls(3, "settings/panel")
        .on_pick(|s: &mut AppState, idx: usize, tx: &mut Tx| {
            let next = settings_section_from_index(idx);
            s.set_settings_section(next);
            tx.announce(
                format!("{} settings", settings_section_label(next)),
                LiveRegion::Polite,
            );
        });
    tabs_builder = if compact {
        tabs_builder.width(None)
    } else {
        tabs_builder.fit()
    };
    let tabs = tabs_builder.build(k).max_w_full();

    let header_px = if compact { 14.0 } else { 24.0 };
    let header_pt = if compact { 10.0 } else { 4.0 };
    let header = col()
        .key("settings/header")
        .w_full()
        .px(header_px)
        .pt(header_pt)
        .pb(12.0)
        .gap(10.0)
        .border_sides([0.0, 0.0, 1.0, 0.0], border)
        .child(
            col()
                .key("settings/header-copy")
                .w_full()
                .gap(2.0)
                .child(
                    text("Settings")
                        .key("settings/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Appearance, session security, vault migration, and post-quantum architecture.")
                        .key("settings/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("settings/tabs-wrap")
                .w_full()
                .min_w(0.0)
                .child(tabs),
        );

    let panel = match active {
        SettingsSection::Appearance => {
            scrollable_panel(compact, appearance_section(state, compact, k, ext))
        }
        SettingsSection::Security => {
            scrollable_panel(compact, security_section(state, compact, k, ext))
        }
        SettingsSection::ImportExport => import_export_section(unlocked, compact, k, ext, layer),
        SettingsSection::About => {
            scrollable_panel(compact, about_section(state, unlocked, compact, k, ext))
        }
    };

    let mut root = col()
        .key("settings/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01);

    if !compact {
        root = root.child(drag_strip("settings/titlebar-drag", 0.0));
    }

    root.child(header).child(panel)
}

fn scrollable_panel(compact: bool, cards: Vec<El>) -> El {
    let mut inner = col()
        .key("settings/panel-inner")
        .w_full()
        .px(if compact { 14.0 } else { 24.0 })
        .py(if compact { 14.0 } else { 18.0 })
        .gap(if compact { 12.0 } else { 14.0 })
        .children(cards);
    if !compact {
        inner = inner.max_w(DESKTOP_SETTINGS_MAX_W);
    }

    col()
        .key("settings/panel")
        .role("tabpanel")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(inner)
}

fn appearance_section(state: &AppState, compact: bool, k: &Kit, ext: &BasePassExt) -> Vec<El> {
    let label_w = desktop_label_width(k);
    let pref = state.theme_preference();

    let theme_segmented = SegmentedControl::new(&THEME_LABELS, Some(pref.index()))
        .key("settings/theme-segmented")
        .label("Theme preference")
        .width(if compact { None } else { Some(232.0) })
        .on_pick(|s: &mut AppState, idx: usize, tx: &mut Tx| {
            let next = ThemePreference::from_index(idx);
            s.set_theme_preference(next, tx);
            tx.announce(format!("Theme set to {}", next.label()), LiveRegion::Polite);
        })
        .build(k);

    let appearance_card = field_card("settings/appearance-card")
        .title("Appearance")
        .gap(10.0)
        .child(
            field_row("settings/theme-row", "Theme", theme_segmented)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(
            text("Follows your operating system appearance by default. Choose Dark or Light to override system polarity for this window.")
                .key("settings/appearance-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .build(k, ext);

    let active_polarity = status_pill(
        "settings/polarity-pill",
        if k.dark { "Dark Ink" } else { "Light Bone" },
        Some(&icons::raw::MONITOR),
        PillTone::Muted,
        k,
        ext,
    );

    let increased_contrast = k.is_increased_contrast();
    let contrast_pill = status_pill(
        "settings/contrast-pill",
        if increased_contrast {
            "Increased Contrast (AAA)"
        } else {
            "Standard (WCAG AA)"
        },
        Some(&icons::raw::EYE),
        if increased_contrast {
            PillTone::Accent
        } else {
            PillTone::Muted
        },
        k,
        ext,
    );

    let reduced_motion = state.responsive.nav_drawer.reduced_motion();
    let motion_pill = status_pill(
        "settings/motion-pill",
        if reduced_motion {
            "Reduced Motion Active"
        } else {
            "Follows OS Reduce Motion"
        },
        Some(&icons::raw::SPARKLES),
        PillTone::Muted,
        k,
        ext,
    );

    let scale_pct = (k.text_scale() * 100.0).round() as u32;
    let text_scale_pill = status_pill(
        "settings/text-scale-pill",
        format!("{scale_pct}%"),
        None,
        PillTone::Muted,
        k,
        ext,
    );

    let system_card = field_card("settings/system-prefs-card")
        .title("System Display & Accessibility")
        .gap(8.0)
        .child(
            field_row("settings/polarity-row", "Active Mode", active_polarity)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/system-div-1", k))
        .child(
            field_row("settings/contrast-row", "Contrast", contrast_pill)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/system-div-2", k))
        .child(
            field_row("settings/motion-row", "Motion", motion_pill)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/system-div-3", k))
        .child(
            field_row("settings/text-scale-row", "Text Scale", text_scale_pill)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .build(k, ext);

    vec![appearance_card, system_card]
}

fn security_section(state: &AppState, compact: bool, k: &Kit, ext: &BasePassExt) -> Vec<El> {
    let label_w = desktop_label_width(k);
    let sec = &state.desktop.security;
    let sc = &state.desktop.shortcuts;

    // 1. Auto-lock & clipboard card
    let mut presets_row = row()
        .key("settings/idle-presets")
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
                .key(format!("settings/idle-preset/{secs}")),
        );
    }

    let clipboard_pill = status_pill(
        "settings/clipboard-clear-pill",
        format!("Auto-clears after {SECRET_CLIPBOARD_CLEAR_SECS} s"),
        Some(&icons::raw::CLIPBOARD_CHECK),
        PillTone::Accent,
        k,
        ext,
    );
    let clipboard_val = col()
        .key("settings/clipboard-clear-copy")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(clipboard_pill)
        .child(
            text("Secrets copied from BasePass are marked concealed and wiped automatically.")
                .key("settings/clipboard-clear-help")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    let mut clipboard_row = field_row("settings/clipboard-clear-row", "Clipboard", clipboard_val)
        .label_width(label_w)
        .stacked(compact);
    if state.desktop.clipboard_countdown.is_some() {
        clipboard_row = clipboard_row.trailing(
            Button::new("Clear Now")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| clear_clipboard_now(s, tx))
                .build(k)
                .key("settings/clipboard-clear-btn"),
        );
    }

    let security_card = field_card("settings/security-card")
        .title("Auto-Lock & Clipboard")
        .gap(10.0)
        .child(switch_row(
            "settings/auto-lock-row",
            "settings/auto-lock-switch",
            "Auto-lock vault after system inactivity",
            sec.auto_lock_enabled,
            false,
            compact,
            k,
            |s: &mut AppState| {
                s.desktop.security.auto_lock_enabled = !s.desktop.security.auto_lock_enabled;
            },
        ))
        .child(
            field_row("settings/idle-timeout-row", "Idle timeout", presets_row)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(switch_row(
            "settings/lock-sleep-row",
            "settings/lock-sleep-switch",
            "Lock immediately on system sleep",
            sec.lock_on_sleep,
            false,
            compact,
            k,
            |s: &mut AppState| {
                s.desktop.security.lock_on_sleep = !s.desktop.security.lock_on_sleep;
            },
        ))
        .child(switch_row(
            "settings/lock-screen-row",
            "settings/lock-screen-switch",
            "Lock immediately when screen locks or session switches",
            sec.lock_on_screen_lock,
            false,
            compact,
            k,
            |s: &mut AppState| {
                s.desktop.security.lock_on_screen_lock = !s.desktop.security.lock_on_screen_lock;
            },
        ))
        .child(row_hairline("settings/security-div-clipboard", k))
        .child(clipboard_row.build(k))
        .build(k, ext);

    // 2. Screen-capture protection card (honest OS support, WCAG 1.4.1 icon + text)
    let capture_supported = sec.capture_support == CaptureProtectionSupport::Supported;
    let capture_badge = status_pill(
        "desktop/capture-support-badge",
        sec.capture_support.badge_label(),
        Some(if capture_supported {
            &icons::raw::SHIELD_CHECK
        } else {
            &icons::raw::TRIANGLE_ALERT
        }),
        if capture_supported {
            PillTone::Success
        } else {
            PillTone::Warning
        },
        k,
        ext,
    );

    let capture_detail = if !capture_supported {
        Callout::warning()
            .title("Linux Compositor Limitation")
            .description(sec.capture_support.explanation())
            .build(k)
            .key("settings/capture-linux-callout")
    } else {
        text(sec.capture_support.explanation())
            .key("settings/capture-help")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
    };

    let capture_card = field_card("settings/capture-card")
        .title("Screen-Capture Protection")
        .gap(10.0)
        .child(
            field_row("settings/capture-status-row", "OS Support", capture_badge)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(switch_row(
            "settings/capture-row",
            "settings/capture-switch",
            "Exclude BasePass window from screenshots and screen sharing",
            sec.exclude_from_capture && capture_supported,
            !capture_supported,
            compact,
            k,
            |s: &mut AppState| {
                if s.desktop.security.capture_support == CaptureProtectionSupport::Supported {
                    s.desktop.security.exclude_from_capture =
                        !s.desktop.security.exclude_from_capture;
                }
            },
        ))
        .child(capture_detail)
        .build(k, ext);

    // 3. Global shortcuts & local services card
    let recorder_w = if compact { 200.0 } else { 210.0 };
    let quick_recorder = ShortcutRecorder::new(
        "settings/shortcut-quick-access",
        &sc.quick_access_recorder,
        |s: &mut AppState| &mut s.desktop.shortcuts.quick_access_recorder,
    )
    .label("Quick Access global shortcut")
    .width(recorder_w)
    .on_change(|s: &mut AppState, proposed, _tx| {
        let validated =
            shortcuts::validate_shortcut_change(&s.desktop.shortcuts.lock_accelerator, proposed)?;
        s.desktop.shortcuts.quick_access_accelerator =
            validated.unwrap_or_else(|| DEFAULT_QUICK_ACCESS_SHORTCUT.to_owned());
        Ok(())
    })
    .build(k);

    let lock_recorder = ShortcutRecorder::new(
        "settings/shortcut-lock",
        &sc.lock_recorder,
        |s: &mut AppState| &mut s.desktop.shortcuts.lock_recorder,
    )
    .label("Lock Vault global shortcut")
    .width(recorder_w)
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

    let quick_value = col()
        .key("settings/shortcut-quick-copy")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(quick_recorder)
        .child(
            text(sc.quick_access_accelerator.as_str())
                .key("settings/shortcut-quick-hint")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let lock_value = col()
        .key("settings/shortcut-lock-copy")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(lock_recorder)
        .child(
            text(sc.lock_accelerator.as_str())
                .key("settings/shortcut-lock-hint")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let in_app_hints = row()
        .key("settings/in-app-hints")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center()
        .child(status_pill(
            "settings/hint-search",
            format!("Search {}", shortcuts::format_shortcut_hint("K")),
            None,
            PillTone::Muted,
            k,
            ext,
        ))
        .child(status_pill(
            "settings/hint-lock",
            format!("Lock {}", shortcuts::format_shortcut_hint("L")),
            None,
            PillTone::Muted,
            k,
            ext,
        ))
        .child(status_pill(
            "settings/hint-settings",
            format!("Settings {}", shortcuts::format_shortcut_hint(",")),
            None,
            PillTone::Muted,
            k,
            ext,
        ));

    let ipc_listening = state.desktop.ipc_listening;
    let ipc_pill = status_pill(
        "settings/ipc-status-pill",
        if ipc_listening {
            "Listening (X-Wing)"
        } else {
            "Stopped"
        },
        Some(if ipc_listening {
            &icons::raw::SHIELD_CHECK
        } else {
            &icons::raw::WIFI_OFF
        }),
        if ipc_listening {
            PillTone::Success
        } else {
            PillTone::Muted
        },
        k,
        ext,
    );
    let ipc_toggle_btn = Button::new(if ipc_listening {
        "Stop IPC"
    } else {
        "Start IPC"
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .press_on_return(true)
    .on_press(|s: &mut AppState| {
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
    .key("settings/ipc-toggle-btn");

    let ssh_listening = state.desktop.ssh_agent_listening;
    let ssh_pill = status_pill(
        "settings/ssh-status-pill",
        if ssh_listening {
            "Listening"
        } else {
            "Stopped"
        },
        Some(if ssh_listening {
            &icons::raw::TERMINAL
        } else {
            &icons::raw::WIFI_OFF
        }),
        if ssh_listening {
            PillTone::Success
        } else {
            PillTone::Muted
        },
        k,
        ext,
    );
    let mut ssh_value = col()
        .key("settings/ssh-status-copy")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(ssh_pill);
    if let Some(ep) = &state.desktop.ssh_agent_endpoint {
        ssh_value = ssh_value.child(
            text(ep.as_str())
                .key("settings/ssh-endpoint")
                .font(ext.secret_mono)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    let ssh_toggle_btn = Button::new(if ssh_listening {
        "Stop Agent"
    } else {
        "Start Agent"
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .press_on_return(true)
    .on_press(|s: &mut AppState| {
        let cmd = if s.desktop.ssh_agent_listening {
            DesktopCommand::StopSshAgent
        } else {
            DesktopCommand::StartSshAgent
        };
        if let Some(worker) = &s.worker {
            let _ = worker.send(WorkerCommand::Desktop(cmd));
        } else {
            s.desktop.ssh_agent_listening = !s.desktop.ssh_agent_listening;
        }
    })
    .build(k)
    .key("settings/ssh-toggle-btn");

    let shortcuts_card = field_card("settings/shortcuts-card")
        .title("Global Shortcuts & Local Services")
        .gap(10.0)
        .child(
            field_row("settings/shortcut-quick-row", "Quick Access", quick_value)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/shortcuts-div-1", k))
        .child(
            field_row("settings/shortcut-lock-row", "Lock Vault", lock_value)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/shortcuts-div-2", k))
        .child(
            field_row("settings/shortcuts-app-row", "Shortcuts", in_app_hints)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/shortcuts-div-3", k))
        .child(
            field_row("settings/ipc-row", "Local IPC", ipc_pill)
                .label_width(label_w)
                .stacked(compact)
                .trailing(ipc_toggle_btn)
                .build(k),
        )
        .child(row_hairline("settings/shortcuts-div-4", k))
        .child(
            field_row("settings/ssh-row", "SSH Agent", ssh_value)
                .label_width(label_w)
                .stacked(compact)
                .trailing(ssh_toggle_btn)
                .build(k),
        )
        .build(k, ext);

    vec![security_card, capture_card, shortcuts_card]
}

fn import_export_section(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    if compact {
        return col()
            .key("settings/panel")
            .role("tabpanel")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(crate::views::import_export::compact_main_view(
                unlocked, k, ext, layer,
            ));
    }

    let border = hairline_border(k);
    row()
        .key("settings/panel")
        .role("tabpanel")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(
            col()
                .key("settings/import-export-main")
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .child(crate::views::import_export::embedded_view(
                    unlocked, k, ext, layer,
                )),
        )
        .child(
            col()
                .key("settings/import-export-export")
                .w(DESKTOP_EXPORT_PANEL_W)
                .min_w(300.0)
                .h_full()
                .min_h(0.0)
                .border_sides([0.0, 0.0, 0.0, 1.0], border)
                .child(crate::views::import_export::inspector_view(
                    unlocked, k, ext,
                )),
        )
}

fn about_section(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &BasePassExt,
) -> Vec<El> {
    let label_w = desktop_label_width(k);

    let mark = brand::mark_l(k.dark, 56.0)
        .key("settings/about-mark")
        .a11y_hidden();

    let wordmark_el = if compact {
        brand::wordmark_sm(k, ext)
    } else {
        brand::wordmark(k, ext)
    }
    .key("settings/about-wordmark");

    let version_pill = status_pill(
        "settings/about-version",
        format!("v{}", env!("CARGO_PKG_VERSION")),
        None,
        PillTone::Muted,
        k,
        ext,
    );

    let about_copy = col()
        .key("settings/about-copy")
        .gap(4.0)
        .child(
            row()
                .key("settings/about-title-row")
                .w_full()
                .gap(8.0)
                .items_center()
                .flex_wrap()
                .child(wordmark_el)
                .child(version_pill),
        )
        .child(
            text("Zero-knowledge local-first vault synced via Private Base E2EE")
                .key("settings/about-tagline")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    let hero = if compact {
        col()
            .key("settings/about-hero")
            .w_full()
            .gap(12.0)
            .items_start()
            .child(mark)
            .child(about_copy.w_full())
    } else {
        row()
            .key("settings/about-hero")
            .w_full()
            .gap(16.0)
            .items_center()
            .child(mark)
            .child(about_copy.grow(1.0).min_w(0.0))
    };

    let about_card = field_card("settings/about-card")
        .gap(10.0)
        .child(hero)
        .child(row_hairline("settings/about-div", k))
        .child(
            field_row(
                "settings/about-vault-row",
                "Active Vault",
                text(format!(
                    "{} ({} items)",
                    unlocked.vault_name,
                    unlocked.active_item_count()
                ))
                .key("settings/about-vault-val")
                .font(k.ty.ui_compact)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
            )
            .label_width(label_w)
            .stacked(compact)
            .build(k),
        )
        .child(row_hairline("settings/about-div-sync", k))
        .child(
            field_row(
                "settings/about-sync-row",
                "Sync Engine",
                col()
                    .key("settings/about-sync-val")
                    .w_full()
                    .gap(4.0)
                    .items_start()
                    .child(status_pill(
                        "settings/about-sync-pill",
                        "Private Base · E2EE",
                        Some(&icons::raw::SHIELD_CHECK),
                        PillTone::Success,
                        k,
                        ext,
                    ))
                    .child(
                        text(format!(
                            "Zero-server client ({} / {})",
                            state.client_config.environment, state.client_config.region
                        ))
                        .key("settings/about-sync-meta")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                    ),
            )
            .label_width(label_w)
            .stacked(compact)
            .build(k),
        )
        .build(k, ext);

    // Full Post-Quantum Cryptography Summary card (Owner Ruling #4)
    let pq_card = field_card("settings/pq-architecture-card")
        .title("Post-Quantum Cryptography Summary")
        .gap(8.0)
        .child(pq_row(
            "settings/pq-kex",
            "Key Exchange",
            "X-Wing (X25519 + ML-KEM-768)",
            "Hybrid post-quantum key encapsulation for sharing, sends, requests, and local IPC.",
            label_w,
            compact,
            k,
        ))
        .child(row_hairline("settings/pq-div-1", k))
        .child(pq_row(
            "settings/pq-sig",
            "Signatures",
            "ML-DSA-65",
            "Post-quantum signatures for passkeys, vault rotation, and signed audit evidence (with classical WebAuthn compatibility).",
            label_w,
            compact,
            k,
        ))
        .child(row_hairline("settings/pq-div-2", k))
        .child(pq_row(
            "settings/pq-vault",
            "Vault Crypto",
            "XChaCha20-Poly1305 · SQLCipher · Argon2id",
            "Authenticated item encryption, encrypted local storage, and memory-hard master key derivation.",
            label_w,
            compact,
            k,
        ))
        .child(row_hairline("settings/pq-div-3", k))
        .child(pq_row(
            "settings/pq-memory",
            "Memory",
            "ZeroizingVaultState + Concealed Clipboard",
            "Unlocked secrets are wiped immediately on lock, sleep, or idle timeout; copied secrets auto-clear.",
            label_w,
            compact,
            k,
        ))
        .build(k, ext);

    vec![about_card, pq_card]
}

fn pq_row(
    key: &str,
    label: &str,
    headline: &str,
    detail: &str,
    label_w: f32,
    compact: bool,
    k: &Kit,
) -> El {
    let mut val_key = String::with_capacity(key.len() + 5);
    val_key.push_str(key);
    val_key.push_str("/copy");
    let mut head_key = String::with_capacity(key.len() + 9);
    head_key.push_str(key);
    head_key.push_str("/headline");
    let mut detail_key = String::with_capacity(key.len() + 7);
    detail_key.push_str(key);
    detail_key.push_str("/detail");

    let value = col()
        .key(val_key)
        .w_full()
        .gap(2.0)
        .child(
            text(headline)
                .key(head_key)
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text(detail)
                .key(detail_key)
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    field_row(key, label, value)
        .label_width(label_w)
        .stacked(compact)
        .build(k)
}

#[allow(clippy::too_many_arguments)]
fn switch_row(
    row_key: &str,
    switch_key: &str,
    label: &str,
    checked: bool,
    disabled: bool,
    compact: bool,
    k: &Kit,
    on_toggle: impl Fn(&mut AppState) + 'static,
) -> El {
    let mut label_key = String::with_capacity(row_key.len() + 6);
    label_key.push_str(row_key);
    label_key.push_str("/label");

    let mut sw = Switch::new(checked)
        .key(switch_key)
        .label(label)
        .hide_label()
        .disabled(disabled)
        .on_toggle(on_toggle)
        .build(k);

    let mut line = row()
        .key(row_key)
        .w_full()
        .gap(12.0)
        .items_center()
        .justify_between();

    if compact {
        line = line.min_h(metrics::TOUCH_TARGET_MIN);
        sw = sw
            .min_w(metrics::TOUCH_TARGET_MIN)
            .min_h(metrics::TOUCH_TARGET_MIN);
    }

    line.child(
        text(label)
            .key(label_key)
            .font(k.ty.ui_compact)
            .color(if disabled {
                k.c.text_faint
            } else {
                k.c.text_base
            })
            .wrap()
            .grow(1.0)
            .min_w(0.0),
    )
    .child(sw)
}

#[inline]
fn row_hairline(key: &str, k: &Kit) -> El {
    el().key(key)
        .w_full()
        .h(1.0)
        .fill(hairline_border(k))
        .a11y_hidden()
}

#[inline]
fn hairline_border(k: &Kit) -> rune::Color {
    if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}

#[inline]
fn desktop_label_width(k: &Kit) -> f32 {
    k.text_size(metrics::FIELD_LABEL_W)
}

#[inline]
const fn settings_section_index(section: SettingsSection) -> usize {
    match section {
        SettingsSection::Appearance => 0,
        SettingsSection::Security => 1,
        SettingsSection::ImportExport => 2,
        SettingsSection::About => 3,
    }
}

#[inline]
const fn settings_section_from_index(idx: usize) -> SettingsSection {
    match idx {
        1 => SettingsSection::Security,
        2 => SettingsSection::ImportExport,
        3 => SettingsSection::About,
        _ => SettingsSection::Appearance,
    }
}

#[inline]
const fn settings_section_label(section: SettingsSection) -> &'static str {
    match section {
        SettingsSection::Appearance => "Appearance",
        SettingsSection::Security => "Security",
        SettingsSection::ImportExport => "Import & Export",
        SettingsSection::About => "About",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_section_index_round_trip() {
        let sections = [
            SettingsSection::Appearance,
            SettingsSection::Security,
            SettingsSection::ImportExport,
            SettingsSection::About,
        ];
        for (expected_idx, section) in sections.into_iter().enumerate() {
            assert_eq!(settings_section_index(section), expected_idx);
            assert_eq!(settings_section_from_index(expected_idx), section);
            assert!(!settings_section_label(section).is_empty());
        }
        assert_eq!(settings_section_from_index(99), SettingsSection::Appearance);
    }
}
