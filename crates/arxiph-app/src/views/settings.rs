// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unified Settings & About view (Owner Rulings #1, #4, #5 + Wave 10 `G01`, `G03`, `G11`, `G14`,
//! `G15`).
//!
//! Organizes application preferences into five accessible tab sections (`§4.5` `SettingsSection`):
//! - [`SettingsSection::Appearance`]: System / Dark / Light segmented theme switch (persisted via
//!   `settings_store`) + live OS display & accessibility indicators.
//! - [`SettingsSection::Security`]: Auto-lock policy (`ApplyLockConfig`), editable concealed
//!   clipboard auto-clear presets (`10s / 30s / 60s / 120s`), dynamic OS screen-capture exclusion,
//!   global shortcut recorders, Unlock Enrollment & Key Gates (`ChangeMasterPassword`, Biometric,
//!   Security Key PRF, 90-day M22 Self-Test), embedded Recovery Center (`views/recovery_center`),
//!   Local Integrations (OpenSSH agent + Git `SSHSIG` / `allowed_signers`, local `arxiph-mcp`
//!   status/pair helper, paired IPC clients list with Revoke), and Privacy & Cloud Data erasure.
//! - [`SettingsSection::SyncAndDevices`]: Embedded Sync & Devices diagnostics (`views/sync_diagnostics`).
//! - [`SettingsSection::ImportExport`]: Direct embedded vault import & export wizard (Ruling #1).
//! - [`SettingsSection::About`]: P2 Diamond Ring mark, version, zero-server Private Base summary,
//!   and full post-quantum cryptography breakdown (Ruling #4).

use std::borrow::Cow;
#[cfg(not(target_os = "ios"))]
use std::path::Path;

#[cfg(not(target_os = "ios"))]
use arxiph_core::item::ItemContent;
#[cfg(not(target_os = "ios"))]
use arxiph_crypto::secret::ExposeSecret;
use arxiph_crypto::secret::secret_string;
#[cfg(not(target_os = "ios"))]
use arxiph_ssh::git::{render_allowed_signers, render_git_ssh_signing_config};
use arxiph_theme::{ArxiphExt, Kit, brand, icons, metrics};
use privatebase::KeyGateKind;
use privatebase::sync_engine::FactorKind;
use rune::{El, LiveRegion, ScrollSpec, Tx, col, el, row, text};
#[cfg(not(target_os = "ios"))]
use rune_kit_core::ShortcutRecorder;
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Field, SegmentedControl, Switch, TextInput,
};

use crate::desktop::ctap_prompt::{
    ARXIPH_UNLOCK_RP_ID, is_passkey_prf_supported_on_platform, passkey_prf_unavailable_reason,
};
#[cfg(not(target_os = "ios"))]
use crate::desktop::mcp_server::{render_mcp_client_config_json, validate_mcp_bind_input};
use crate::desktop::security::{
    AUTO_LOCK_PRESETS_SECS, CLIPBOARD_CLEAR_PRESETS_SECS, apply_exclude_from_capture,
    clear_clipboard_now, configured_clipboard_clear_secs, dispatch_lock_config, format_idle_preset,
    persist_app_settings_async, set_configured_clipboard_clear_secs,
};
#[cfg(not(target_os = "ios"))]
use crate::desktop::{shortcuts, tray};
use crate::desktop_state::CaptureProtectionSupport;
#[cfg(not(target_os = "ios"))]
use crate::desktop_state::{DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT, DesktopCommand};
use crate::state::{
    AppState, SecurityPromptKind, SettingsSection, ThemePreference, ZeroizingVaultState,
};
use crate::views::components::{
    PillTone, field_card, field_row, scroll_safe_disabled, status_pill,
};
use crate::views::{account_settings, recovery_center, sync_diagnostics};
use crate::worker::WorkerCommand;

/// Ordered tab labels matching [`SettingsSection`] (`§4.5`).
const SETTINGS_TAB_LABELS: [&str; 7] = [
    "Appearance",
    "Security",
    "Agents",
    "Sync & Devices",
    "Import & Export",
    crate::contacts_strings::SETTINGS_TAB_ACCOUNT,
    "About",
];

/// Compact phone/tablet tab labels sized to fit `320..834 pt` viewports cleanly without truncation.
const SETTINGS_TAB_LABELS_COMPACT: [&str; 7] = [
    "Theme",
    "Security",
    "Agents",
    "Sync",
    "Import",
    crate::contacts_strings::SETTINGS_TAB_ACCOUNT,
    "About",
];

/// Ordered theme segmented-control labels matching [`ThemePreference::ALL`].
const THEME_LABELS: [&str; 3] = ["System", "Dark", "Light"];

/// Maximum readable content width for Settings cards on wide desktop viewports.
const DESKTOP_SETTINGS_MAX_W: f32 = 760.0;

/// Width of the right-hand Export Vault panel when `SettingsSection::ImportExport` is active on
/// desktop viewports.
const DESKTOP_EXPORT_PANEL_W: f32 = 340.0;

/// Render the desktop Settings & About main view.
#[must_use]
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    settings_shell(state, unlocked, false, k, ext, layer)
}

/// Render the Compact (`< 640 pt`) phone Settings & About view.
#[must_use]
pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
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
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let active = state.settings_section();
    let border = hairline_border(k);

    let tabs = if compact {
        let mut wrap_tabs = row()
            .key("settings/tabs")
            .role("tablist")
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .items_center();
        for (idx, label) in SETTINGS_TAB_LABELS_COMPACT.iter().enumerate() {
            let section = settings_section_from_index(idx);
            let is_active = section == active;
            wrap_tabs = wrap_tabs.child(
                Button::new(*label)
                    .variant(if is_active {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        s.set_settings_section(section);
                        refresh_settings_section(s, section);
                        tx.announce(
                            format!("{} settings", settings_section_label(section)),
                            LiveRegion::Polite,
                        );
                    })
                    .build(k)
                    .key(format!("settings/tab/{idx}")),
            );
        }
        wrap_tabs
    } else {
        SegmentedControl::new(&SETTINGS_TAB_LABELS, Some(settings_section_index(active)))
            .key("settings/tabs")
            .label("Settings sections")
            .as_tabs()
            .controls(0, "settings/panel")
            .controls(1, "settings/panel")
            .controls(2, "settings/panel")
            .controls(3, "settings/panel")
            .controls(4, "settings/panel")
            .controls(5, "settings/panel")
            .controls(6, "settings/panel")
            .on_pick(|s: &mut AppState, idx: usize, tx: &mut Tx| {
                let next = settings_section_from_index(idx);
                s.set_settings_section(next);
                refresh_settings_section(s, next);
                tx.announce(
                    format!("{} settings", settings_section_label(next)),
                    LiveRegion::Polite,
                );
            })
            .fit()
            .build(k)
            .max_w_full()
    };

    let header_px = if compact { 14.0 } else { 24.0 };
    let header_pt = if compact { 10.0 } else { 14.0 };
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
                    text("Appearance, unlock & recovery, device sync, vault migration, and post-quantum architecture.")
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
        SettingsSection::Security => scrollable_panel(
            compact,
            security_section(state, unlocked, compact, k, ext, layer),
        ),
        SettingsSection::Agents => {
            scrollable_panel(compact, agents_section(state, unlocked, compact, k, ext))
        }
        SettingsSection::SyncAndDevices => scrollable_panel(
            compact,
            vec![sync_diagnostics::panel_view(
                state, unlocked, compact, k, ext, layer,
            )],
        ),
        SettingsSection::ImportExport => import_export_section(unlocked, compact, k, ext, layer),
        SettingsSection::Account => scrollable_panel(
            compact,
            account_settings::account_section(state, unlocked, compact, k, ext, layer),
        ),
        SettingsSection::About => {
            scrollable_panel(compact, about_section(state, unlocked, compact, k, ext))
        }
    };

    col()
        .key("settings/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(panel)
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

fn appearance_section(state: &AppState, compact: bool, k: &Kit, ext: &ArxiphExt) -> Vec<El> {
    let label_w = desktop_label_width(k);
    let pref = state.theme_preference();

    let theme_segmented = SegmentedControl::new(&THEME_LABELS, Some(pref.index()))
        .key("settings/theme-segmented")
        .label("Theme preference")
        .width(if compact { None } else { Some(232.0) })
        .on_pick(|s: &mut AppState, idx: usize, tx: &mut Tx| {
            let next = ThemePreference::from_index(idx);
            s.set_theme_preference(next, tx);
            persist_app_settings_async(s);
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
            text("Follows your operating system appearance by default. Choose Dark or Light to override polarity; saved automatically.")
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

fn security_section(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> Vec<El> {
    let label_w = desktop_label_width(k);
    let sec = &state.desktop.security;
    let sc = &state.desktop.shortcuts;
    let has_worker = state.worker.is_some();

    // 0. Post-Quantum Security Level (`Standard` vs `CNSA 2.0`, default ON for new vaults)
    //    plus Quantum exposure section.
    let security_level_card =
        build_security_level_card(unlocked, has_worker, compact, label_w, k, ext);
    let quantum_card = crate::views::watchtower::quantum_exposure_card(
        &unlocked.feature_views.watchtower.quantum_exposure,
        compact,
        k,
        ext,
    );

    // 1. Auto-lock & editable clipboard timeout card
    let mut presets_row = row()
        .key("settings/idle-presets")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for &secs in AUTO_LOCK_PRESETS_SECS {
        let active = sec.auto_lock_idle_secs == secs;
        let label = format_idle_preset(secs);
        let variant = if active {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        };
        presets_row = presets_row.child(
            scroll_safe_disabled(
                Button::new(label)
                    .variant(variant)
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState| {
                        s.desktop.security.auto_lock_idle_secs = secs;
                        dispatch_lock_config(s);
                        persist_app_settings_async(s);
                    }),
                !sec.auto_lock_enabled,
                variant,
                k,
            )
            .build(k)
            .key(format!("settings/idle-preset/{secs}")),
        );
    }

    let current_clip_secs = configured_clipboard_clear_secs();
    let mut clip_presets_row = row()
        .key("settings/clipboard-presets")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for &secs in CLIPBOARD_CLEAR_PRESETS_SECS {
        let active = current_clip_secs == secs;
        clip_presets_row = clip_presets_row.child(
            Button::new(format!("{secs}s"))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    set_configured_clipboard_clear_secs(secs);
                    persist_app_settings_async(s);
                    tx.announce(
                        format!("Secret clipboard auto-clear set to {secs} seconds"),
                        LiveRegion::Polite,
                    );
                })
                .build(k)
                .key(format!("settings/clipboard-preset/{secs}")),
        );
    }

    let clipboard_val = col()
        .key("settings/clipboard-clear-copy")
        .w_full()
        .gap(6.0)
        .items_start()
        .child(clip_presets_row)
        .child(
            text("Secrets copied from Arxiph are marked concealed and wiped automatically.")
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
                dispatch_lock_config(s);
                persist_app_settings_async(s);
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
                dispatch_lock_config(s);
                persist_app_settings_async(s);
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
                dispatch_lock_config(s);
                persist_app_settings_async(s);
            },
        ))
        .child(row_hairline("settings/security-div-clipboard", k))
        .child(clipboard_row.build(k))
        .build(k, ext);

    // 2. Unlock Methods & Key Gates card (`G03`)
    let unlock_card = build_unlock_enrollment_card(unlocked, has_worker, compact, label_w, k, ext);

    // 3. Recovery Center panel (`G14`, `views/recovery_center.rs`)
    let recovery_panel = recovery_center::panel_view(state, unlocked, compact, k, ext, layer);

    // 4. Screen-capture protection card (dynamic `WindowHandle::set_exclude_from_capture`)
    let capture_supported = sec.capture_support == CaptureProtectionSupport::Supported;
    let capture_ios_shield = sec.capture_support == CaptureProtectionSupport::IosPrivacyShield;
    let capture_badge = status_pill(
        "settings/capture-support-badge",
        sec.capture_support.badge_label(),
        Some(if capture_supported || capture_ios_shield {
            &icons::raw::SHIELD_CHECK
        } else {
            &icons::raw::TRIANGLE_ALERT
        }),
        if capture_supported || capture_ios_shield {
            PillTone::Success
        } else {
            PillTone::Warning
        },
        k,
        ext,
    );

    let capture_detail = if capture_supported || capture_ios_shield {
        text(sec.capture_support.explanation())
            .key("settings/capture-help")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
    } else {
        Callout::warning()
            .title("Linux Compositor Limitation")
            .description(sec.capture_support.explanation())
            .build(k)
            .key("settings/capture-linux-callout")
    };

    let mut capture_card_builder = field_card("settings/capture-card")
        .title("Screen-Capture Protection")
        .gap(10.0)
        .child(
            field_row("settings/capture-status-row", "OS Support", capture_badge)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        );
    if !capture_ios_shield {
        capture_card_builder = capture_card_builder.child(switch_row(
            "settings/capture-row",
            "settings/capture-switch",
            "Exclude Arxiph window from screenshots and screen sharing",
            sec.exclude_from_capture && capture_supported,
            !capture_supported,
            compact,
            k,
            |s: &mut AppState| {
                if s.desktop.security.capture_support == CaptureProtectionSupport::Supported {
                    let next = !s.desktop.security.exclude_from_capture;
                    s.desktop.security.exclude_from_capture = next;
                    apply_exclude_from_capture(next);
                    persist_app_settings_async(s);
                }
            },
        ));
    }
    let capture_card = capture_card_builder.child(capture_detail).build(k, ext);

    // 5. Global Shortcuts & Local Integrations (`G15`: IPC, Paired Clients, SSH Agent + Git SSHSIG, Menu bar)
    let integrations_card = build_shortcuts_and_integrations_card(
        state, unlocked, has_worker, compact, label_w, sc, k, ext,
    );

    // 6. Privacy & Cloud Data card (P2 Server Metadata Inspection + Account Erasure)
    let privacy_card = build_privacy_and_erasure_card(has_worker, k, ext);

    // Mount active secure confirmation dialogs into root overlay `layer` (`BL-04`, `SF-06`).
    // (The share-password prompt belongs to Sync & Devices, which mounts it itself.)
    if unlocked.security_prompt.kind != SecurityPromptKind::ShareAccountPassword {
        mount_security_prompt_dialog(unlocked, has_worker, k, layer);
    }

    vec![
        security_level_card,
        quantum_card,
        security_card,
        unlock_card,
        recovery_panel,
        capture_card,
        integrations_card,
        privacy_card,
    ]
}

fn build_security_level_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    label_w: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let active_level = unlocked.security_level;
    let active_idx = if active_level.is_cnsa2() { 1 } else { 0 };
    let labels = ["Standard", "CNSA 2.0"];

    let level_picker = SegmentedControl::new(&labels, Some(active_idx))
        .key("settings/security-level-segmented")
        .label("Vault cryptographic security level")
        .width(Some(232.0))
        .on_pick(move |s: &mut AppState, idx: usize, tx: &mut Tx| {
            let target = if idx == 1 {
                arxiph_crypto::SecurityLevel::Cnsa2
            } else {
                arxiph_crypto::SecurityLevel::Standard
            };
            if let Some(worker) = &s.worker {
                let _ = worker.send(WorkerCommand::SetVaultSecurityLevel {
                    target_level: target,
                });
            } else if let Some(u) = s.unlocked_mut() {
                if u.security_level == arxiph_crypto::SecurityLevel::Cnsa2
                    && target == arxiph_crypto::SecurityLevel::Standard
                {
                    u.security_level_blocked = Some((
                        target,
                        vec!["CNSA 2.0 vaults cannot be downgraded to Standard.".to_owned()],
                    ));
                } else {
                    u.security_level = target;
                    u.security_level_blocked = None;
                }
            }
            tx.announce(
                format!("Requested {} vault security level", target.display_label()),
                LiveRegion::Polite,
            );
        })
        .build(k);

    let profile_badge = status_pill(
        "settings/security-level-badge",
        active_level.display_label(),
        Some(&icons::raw::SHIELD_CHECK),
        if active_level.is_cnsa2() {
            PillTone::Success
        } else {
            PillTone::Accent
        },
        k,
        ext,
    );

    let alg_detail = if active_level.is_cnsa2() {
        "ML-KEM-1024 (0x02) · ML-DSA-87 (0x12) · TLS 1.3 ML-KEM-1024"
    } else {
        "X-Wing (0x01) · ML-DSA-65 + Ed25519 (0x01) · TLS 1.3 Hybrid PQ"
    };

    let mut card = field_card("settings/security-level-card")
        .title("Post-Quantum Security Level")
        .gap(8.0)
        .child(
            field_row("settings/security-level-row", "Vault level", level_picker)
                .label_width(label_w)
                .stacked(compact)
                .trailing(profile_badge)
                .build(k),
        )
        .child(
            field_row(
                "settings/security-level-algs",
                "Active suite",
                text(alg_detail)
                    .key("settings/security-level-algs-text")
                    .font(ext.secret_mono)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            )
            .label_width(label_w)
            .stacked(compact)
            .build(k),
        )
        .child(
            text(if has_worker {
                "New vaults default to CNSA 2.0. Shared vaults enforce the strictest member level. Switching re-wraps item keys and requires all enrolled devices and agent seats to support the target level."
            } else {
                "New vaults default to CNSA 2.0. Shared vaults enforce the strictest member level. Switching re-wraps item keys and refuses incompatible devices or seats until re-enrolled."
            })
            .key("settings/security-level-help")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        );

    if let Some((blocked_target, participants)) = &unlocked.security_level_blocked
        && !participants.is_empty()
    {
        let formatted = participants
            .iter()
            .map(|entry| {
                let mut chars = entry.chars();
                match chars.next() {
                    Some(first) => format!("• {}{}", first.to_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        card = card.child(
            Callout::warning()
                .title(format!(
                    "Re-enrollment required for {}",
                    blocked_target.display_label()
                ))
                .description(formatted)
                .icon(&icons::raw::TRIANGLE_ALERT)
                .build(k)
                .key("settings/security-level-blocked-callout"),
        );
    }

    card.build(k, ext)
}

fn agents_section(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> Vec<El> {
    let address_card = account_settings::agent_address_card(unlocked, compact, k, ext);
    #[cfg(target_os = "ios")]
    {
        let _ = state;
        return vec![
            address_card,
            field_card("settings/agents-ios-card")
                .title("Desktop Agent Daemons (Unavailable on iOS)")
                .gap(10.0)
                .child(
                    Callout::info()
                        .title("Sandboxed on iOS")
                        .description(
                            "Local HTTP MCP sockets, the outbound MITM secret proxy, fixed protocol endpoints, and one-click desktop CLI config writers cannot run inside the iOS app sandbox. You can still inspect, invite, and revoke Agent Seats from the Navigation Drawer -> Agent Seats.",
                        )
                        .icon(&icons::raw::INFO)
                        .build(k)
                        .key("settings/agents-ios-callout")
                        .w_full(),
                )
                .build(k, ext),
        ];
    }
    #[cfg(not(target_os = "ios"))]
    {
        let label_w = desktop_label_width(k);
        let has_worker = state.worker.is_some();
        let active_sub = state.desktop.agents_sub_tab;

        let sub_bar = row()
            .key("settings/agents-subtabs")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(
                Button::new("Local MCP")
                    .variant(
                        if active_sub == crate::desktop_state::AgentsSubTab::LocalMcp {
                            ButtonVariant::Contrast
                        } else {
                            ButtonVariant::Outline
                        },
                    )
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        s.desktop.agents_sub_tab = crate::desktop_state::AgentsSubTab::LocalMcp;
                    })
                    .build(k)
                    .key("settings/agents-sub-mcp"),
            )
            .child(
                Button::new("Proxy & Endpoints")
                    .variant(
                        if active_sub == crate::desktop_state::AgentsSubTab::ProxyAndEndpoints {
                            ButtonVariant::Contrast
                        } else {
                            ButtonVariant::Outline
                        },
                    )
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        s.desktop.agents_sub_tab =
                            crate::desktop_state::AgentsSubTab::ProxyAndEndpoints;
                    })
                    .build(k)
                    .key("settings/agents-sub-proxy"),
            )
            .child(
                Button::new("Connect Tools")
                    .variant(
                        if active_sub == crate::desktop_state::AgentsSubTab::ConnectTools {
                            ButtonVariant::Contrast
                        } else {
                            ButtonVariant::Outline
                        },
                    )
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        s.desktop.agents_sub_tab = crate::desktop_state::AgentsSubTab::ConnectTools;
                    })
                    .build(k)
                    .key("settings/agents-sub-connect"),
            );

        match active_sub {
            crate::desktop_state::AgentsSubTab::LocalMcp => vec![
                address_card,
                sub_bar,
                build_local_mcp_card(state, has_worker, compact, label_w, k, ext),
            ],
            crate::desktop_state::AgentsSubTab::ProxyAndEndpoints => vec![
                address_card,
                sub_bar,
                crate::views::agent_secrets::build_local_proxy_card(
                    state, has_worker, compact, label_w, k, ext,
                ),
                crate::views::agent_secrets::build_protocol_endpoints_card(
                    state, has_worker, compact, k, ext,
                ),
            ],
            crate::desktop_state::AgentsSubTab::ConnectTools => vec![
                address_card,
                sub_bar,
                crate::views::agent_secrets::build_connect_tools_card(
                    state, has_worker, compact, k, ext,
                ),
            ],
        }
    }
}

fn build_unlock_enrollment_card(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    label_w: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = field_card("settings/unlock-card")
        .title("Unlock Methods & Key Gates")
        .gap(10.0);

    let prf_supported = is_passkey_prf_supported_on_platform();
    let has_biometric_gate = unlocked
        .key_gates
        .iter()
        .any(|g| matches!(g.kind, KeyGateKind::Biometric(_)));
    let has_pin_gate = unlocked
        .key_gates
        .iter()
        .any(|g| g.gate_id == arxiph_platform::unlock::PIN_GATE_ID);
    let first_prf_factor = unlocked
        .recovery_factors
        .iter()
        .find_map(|f| match &f.kind {
            FactorKind::PasskeyPrf {
                rp_id,
                credential_id,
            }
            | FactorKind::Fido2HmacSecret {
                rp_id,
                credential_id,
            } => Some((rp_id.clone(), credential_id.clone())),
            _ => None,
        });

    if !unlocked.key_gates.is_empty() {
        for (idx, gate) in unlocked.key_gates.iter().enumerate() {
            let is_master = matches!(gate.kind, KeyGateKind::MasterPassword);
            let gate_id = gate.gate_id.clone();
            let mut gate_row = row()
                .key(format!("settings/gate-row/{idx}"))
                .w_full()
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    row()
                        .key(format!("settings/gate-info/{idx}"))
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(6.0)
                        .items_center()
                        .child(
                            text(gate.display_name.as_str())
                                .key(format!("settings/gate-name/{idx}"))
                                .font(k.ty.ui_compact)
                                .color(k.c.text_strong)
                                .truncate()
                                .min_w(0.0)
                                .shrink(),
                        )
                        .child(status_pill(
                            format!("settings/gate-kind/{idx}"),
                            match &gate.kind {
                                KeyGateKind::MasterPassword => "Master Password",
                                KeyGateKind::Biometric(_) => "Biometric",
                                KeyGateKind::PasskeyPrf => "Security Key PRF",
                                KeyGateKind::Custom(_) => "Custom",
                            },
                            None,
                            if is_master {
                                PillTone::Accent
                            } else {
                                PillTone::Muted
                            },
                            k,
                            ext,
                        )),
                );
            if !is_master {
                gate_row = gate_row.child(
                    scroll_safe_disabled(
                        Button::new("Remove")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .press_on_return(true)
                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::RemoveKeyGate {
                                        gate_id: gate_id.clone(),
                                    });
                                    tx.announce("Removing unlock key gate", LiveRegion::Polite);
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key(format!("settings/gate-rm/{idx}")),
                );
            }
            card = card.child(gate_row);
        }
        card = card.child(row_hairline("settings/unlock-div-1", k));
    }

    let bio_label: String = if has_biometric_gate {
        "Remove Biometric Unlock".to_owned()
    } else {
        #[cfg(target_os = "macos")]
        {
            "Enroll Touch ID".to_owned()
        }
        #[cfg(target_os = "ios")]
        {
            crate::mobile_bridge::biometric_label_override()
                .map(|l| format!("Enroll {l}"))
                .unwrap_or_else(|| "Enroll Face ID / Touch ID".to_owned())
        }
        #[cfg(target_os = "windows")]
        {
            "Enroll Windows Hello".to_owned()
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
        {
            "Biometric Unavailable on Linux".to_owned()
        }
    };
    let bio_disabled = !has_worker || cfg!(target_os = "linux");

    let mut actions = row()
        .key("settings/unlock-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            scroll_safe_disabled(
                Button::new("Change Master Password")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::KEY_ROUND)
                    .help(
                        "Rotate your master password via Argon2id using a secure confirmation dialog.",
                    )
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.security_prompt
                                .open(SecurityPromptKind::ChangeMasterPassword);
                        }
                        tx.focus_when_shown("settings/pw-modal/current-input", true);
                    }),
                !has_worker,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("settings/change-pw-btn"),
        )
        .child(
            scroll_safe_disabled(
                Button::new(bio_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::FINGERPRINT_PATTERN)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if has_biometric_gate {
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::RemoveBiometric);
                                tx.announce("Removing biometric unlock", LiveRegion::Polite);
                            }
                        } else {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.open(SecurityPromptKind::EnrollBiometric);
                            }
                            tx.focus_when_shown("settings/bio-modal/current-input", true);
                        }
                    }),
                bio_disabled,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("settings/biometric-enroll-btn"),
        )
        .child(
            scroll_safe_disabled(
                Button::new(if has_pin_gate { "Remove PIN" } else { "Set Up PIN" })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::KEY_ROUND)
                    .help("Unlock with a 6-16 digit PIN on this device; your master password always works too.")
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if has_pin_gate {
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::RemovePin);
                                tx.announce("Removing PIN unlock", LiveRegion::Polite);
                            }
                        } else {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.open(SecurityPromptKind::EnrollPin);
                            }
                            tx.focus_when_shown("settings/pin-modal/current-input", true);
                        }
                    }),
                !has_worker,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("settings/pin-enroll-btn"),
        )
        .child(
            scroll_safe_disabled(
                Button::new(if unlocked.passkey_enrolling {
                    "Touch your security key now..."
                } else {
                    "Enroll Security Key (PRF)"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::SHIELD_CHECK)
                .help(if prf_supported {
                    "Enroll a USB/NFC FIDO2 CTAP2 security key as an unlock factor"
                } else {
                    passkey_prf_unavailable_reason()
                })
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt
                            .open(SecurityPromptKind::EnrollPasskeyPrf);
                    }
                    tx.focus_when_shown("settings/prf-modal/current-input", true);
                }),
                !has_worker || !prf_supported || unlocked.passkey_enrolling,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("settings/prf-enroll-btn"),
        );

    if let Some((rp_id, cred_id)) = first_prf_factor {
        actions = actions.child(
            scroll_safe_disabled(
                Button::new("Run 90-Day PRF Self-Test")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::RunPasskeySelfTest {
                                rp_id: rp_id.clone(),
                                credential_id: cred_id.clone(),
                            });
                            tx.announce("Running M22 Passkey PRF self-test", LiveRegion::Polite);
                        }
                    }),
                !has_worker || !prf_supported,
                ButtonVariant::GhostMuted,
                k,
            )
            .build(k)
            .key("settings/prf-selftest-btn"),
        );
    }

    card = card.child(
        field_row("settings/unlock-actions-row", "Actions", actions)
            .label_width(label_w)
            .stacked(compact)
            .build(k),
    );

    if unlocked.passkey_enrolling {
        card = card.child(
            Callout::info()
                .title("Touch your security key now")
                .description(
                    "Connect and touch your USB or NFC FIDO2 security key to finish enrollment.",
                )
                .icon(&icons::raw::KEY_ROUND)
                .build(k)
                .key("settings/prf-touch-prompt")
                .w_full(),
        );
    }

    if !prf_supported {
        card = card.child(
            text(passkey_prf_unavailable_reason())
                .key("settings/prf-platform-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    #[cfg(target_os = "linux")]
    {
        card = card.child(
            text("Biometric unlock (fprintd) is not available on Linux desktop yet; use your master password or a FIDO2 security key.")
                .key("settings/linux-bio-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }

    card.build(k, ext)
}

#[allow(clippy::too_many_arguments)]
fn build_shortcuts_and_integrations_card(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    compact: bool,
    label_w: f32,
    sc: &crate::desktop_state::ShortcutConfigState,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    #[cfg(target_os = "ios")]
    {
        let _ = (state, unlocked, has_worker, compact, label_w, sc);
        return field_card("settings/shortcuts-card")
            .title("iOS System Integrations")
            .gap(10.0)
            .child(
                Callout::info()
                    .title("AutoFill & Passkeys")
                    .description(
                        "Enable Arxiph in iOS Settings -> General -> AutoFill & Passwords to fill logins and passkeys in Safari and apps via the shared App Group. Desktop-only menu bar tray, global hotkeys, local X-Wing Unix-socket IPC, and the local OpenSSH agent socket are unavailable inside the iOS sandbox.",
                    )
                    .icon(&icons::raw::SHIELD_CHECK)
                    .build(k)
                    .key("settings/ios-integrations-callout")
                    .w_full(),
            )
            .build(k, ext);
    }
    #[cfg(not(target_os = "ios"))]
    {
        let recorder_w = if compact { 200.0 } else { 210.0 };
        let quick_recorder = ShortcutRecorder::new(
            "settings/shortcut-quick-access",
            &sc.quick_access_recorder,
            |s: &mut AppState| &mut s.desktop.shortcuts.quick_access_recorder,
        )
        .label("Quick Access global shortcut")
        .width(recorder_w)
        .on_change(|s: &mut AppState, proposed, _tx| {
            let validated = shortcuts::validate_shortcut_change(
                &s.desktop.shortcuts.lock_accelerator,
                proposed,
            )?;
            s.desktop.shortcuts.quick_access_accelerator =
                validated.unwrap_or_else(|| DEFAULT_QUICK_ACCESS_SHORTCUT.to_owned());
            tray::sync_active_tray_menu_for_state(s);
            persist_app_settings_async(s);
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
            tray::sync_active_tray_menu_for_state(s);
            persist_app_settings_async(s);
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

        // Paired IPC clients list (`G15`)
        let mut paired_clients_col = col().key("settings/ipc-clients").w_full().gap(6.0);
        if unlocked.paired_ipc_clients.is_empty() {
            paired_clients_col = paired_clients_col.child(
            text("No paired local CLI, browser, or MCP clients yet. Pair with `arxiph-mcp --pair-ipc` or `arx seats pair-mcp`.")
                .key("settings/ipc-clients-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
        } else {
            for (idx, (client_id, client_label)) in unlocked.paired_ipc_clients.iter().enumerate() {
                let cid = *client_id;
                paired_clients_col = paired_clients_col.child(
                    row()
                        .key(format!("settings/ipc-client/{idx}"))
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap(8.0)
                        .child(
                            text(format!("{client_label} ({cid})"))
                                .key(format!("settings/ipc-client-label/{idx}"))
                                .font(ext.secret_mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            scroll_safe_disabled(
                                Button::new("Revoke")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .press_on_return(true)
                                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                        if let Some(worker) = &s.worker {
                                            let _ = worker.send(WorkerCommand::RevokeIpcClient {
                                                client_id: cid,
                                            });
                                            tx.announce(
                                                "Revoked paired IPC client",
                                                LiveRegion::Polite,
                                            );
                                        }
                                    }),
                                !has_worker,
                                ButtonVariant::Outline,
                                k,
                            )
                            .build(k)
                            .key(format!("settings/ipc-client-revoke/{idx}")),
                        ),
                );
            }
        }

        // OpenSSH Agent + Git SSHSIG / allowed_signers copy helpers (`G15`)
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
        let mut ssh_candidates: Vec<(&str, &str)> = unlocked
            .item_cache
            .values()
            .filter_map(|item| {
                if let ItemContent::SshKey(ssh) = &item.payload.content
                    && !ssh.public_key.trim().is_empty()
                {
                    return Some((item.metadata.title.as_str(), ssh.public_key.as_str()));
                }
                None
            })
            .collect();
        ssh_candidates.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
        let first_ssh_pub: Option<String> = ssh_candidates.first().map(|(_, pk)| (*pk).to_owned());
        let ssh_sock = state.desktop.ssh_agent_endpoint.clone();
        let mut ssh_value = col()
            .key("settings/ssh-status-copy")
            .w_full()
            .gap(6.0)
            .items_start()
            .child(ssh_pill);
        if let Some(ep) = &state.desktop.ssh_agent_endpoint {
            ssh_value = ssh_value.child(
                text(ep.as_str())
                    .key("settings/ssh-endpoint")
                    .font(ext.secret_mono)
                    .color(k.c.text_faint)
                    .selectable(true)
                    .wrap()
                    .w_full(),
            );
        }
        if let Some(pub_key) = first_ssh_pub {
            let pk_git = pub_key.clone();
            let sock_git = ssh_sock.clone();
            let pk_signers = pub_key;
            ssh_value = ssh_value.child(
                row()
                    .key("settings/ssh-git-actions")
                    .gap(6.0)
                    .flex_wrap()
                    .child(
                        Button::new("Copy Git SSHSIG Config")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::COPY)
                            .press_on_return(true)
                            .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                let cfg = render_git_ssh_signing_config(
                                    &pk_git,
                                    Path::new("~/.ssh/allowed_signers"),
                                    sock_git.as_deref(),
                                );
                                tx.copy(cfg);
                                tx.announce("Copied Git SSH signing config", LiveRegion::Polite);
                            })
                            .build(k)
                            .key("settings/ssh-copy-gitconfig-btn"),
                    )
                    .child(
                        Button::new("Copy allowed_signers")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::COPY)
                            .press_on_return(true)
                            .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                match render_allowed_signers("you@example.com", &pk_signers) {
                                    Ok(line) => {
                                        tx.copy(line);
                                        tx.announce(
                                            "Copied allowed_signers entry",
                                            LiveRegion::Polite,
                                        );
                                    }
                                    Err(err) => {
                                        tx.announce(err.to_string(), LiveRegion::Assertive);
                                    }
                                }
                            })
                            .build(k)
                            .key("settings/ssh-copy-signers-btn"),
                    ),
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

        let tray_keep_running = switch_row(
            "settings/tray-keep-running-row",
            "settings/tray-keep-running-switch",
            "Keep Arxiph running in the menu bar / tray when closing the window",
            state.desktop.keep_running_in_tray,
            false,
            compact,
            k,
            |s: &mut AppState| {
                s.desktop.keep_running_in_tray = !s.desktop.keep_running_in_tray;
                persist_app_settings_async(s);
            },
        );

        let notify_agent_requests = switch_row(
            "settings/notify-agent-requests-row",
            "settings/notify-agent-requests-switch",
            "Notify on agent requests",
            state.desktop.notify_agent_requests,
            false,
            compact,
            k,
            |s: &mut AppState| {
                s.desktop.notify_agent_requests = !s.desktop.notify_agent_requests;
                persist_app_settings_async(s);
            },
        );

        field_card("settings/shortcuts-card")
        .title("Global Shortcuts & Local Integrations")
        .gap(10.0)
        .child(tray_keep_running)
        .child(row_hairline("settings/shortcuts-div-notify", k))
        .child(notify_agent_requests)
        .child(row_hairline("settings/shortcuts-div-0", k))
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
        .child(
            text("Tray & in-app shortcut labels update immediately; OS global hotkeys re-bind on next restart.")
                .key("settings/shortcuts-restart-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        )
        .child(row_hairline("settings/shortcuts-div-2", k))
        .child(
            field_row("settings/ipc-row", "Local IPC", ipc_pill)
                .label_width(label_w)
                .stacked(compact)
                .trailing(ipc_toggle_btn)
                .build(k),
        )
        .child(
            field_row("settings/ipc-clients-row", "Paired Clients", paired_clients_col)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/shortcuts-div-3", k))
        .child(
            field_row("settings/ssh-row", "SSH Agent", ssh_value)
                .label_width(label_w)
                .stacked(compact)
                .trailing(ssh_toggle_btn)
                .build(k),
        )
        .build(k, ext)
    }
}

#[cfg(not(target_os = "ios"))]
fn build_local_mcp_card(
    state: &AppState,
    has_worker: bool,
    compact: bool,
    label_w: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mcp = &state.desktop.mcp_server;
    let status_pill_el = if mcp.running {
        status_pill(
            "settings/mcp-status-pill",
            "Running (Loopback)",
            Some(&icons::raw::SHIELD_CHECK),
            PillTone::Success,
            k,
            ext,
        )
    } else if mcp.last_error.is_some() {
        status_pill(
            "settings/mcp-status-pill",
            "Error",
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Danger,
            k,
            ext,
        )
    } else {
        status_pill(
            "settings/mcp-status-pill",
            "Stopped",
            Some(&icons::raw::WIFI_OFF),
            PillTone::Muted,
            k,
            ext,
        )
    };

    let endpoint_display = mcp.display_endpoint_url();
    let status_block = col()
        .key("settings/mcp-status-copy")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(status_pill_el)
        .child(
            text(if let Some(bound) = &mcp.bound_addr {
                format!("Listening on {bound} ({endpoint_display})")
            } else {
                format!("Configured endpoint: {endpoint_display}")
            })
            .key("settings/mcp-endpoint-text")
            .font(ext.secret_mono)
            .color(k.c.text_faint)
            .selectable(true)
            .wrap()
            .w_full(),
        );

    let enable_row = switch_row(
        "settings/mcp-enabled-row",
        "settings/mcp-enabled-switch",
        "Run local HTTP MCP server while this vault is unlocked",
        mcp.enabled,
        false,
        compact,
        k,
        |s: &mut AppState| {
            let next_enabled = !s.desktop.mcp_server.enabled;
            if next_enabled {
                match validate_mcp_bind_input(
                    &s.desktop.mcp_server.host_edit.text,
                    &s.desktop.mcp_server.port_edit.text,
                ) {
                    Ok(addr) => {
                        s.desktop.mcp_server.enabled = true;
                        s.desktop.mcp_server.last_error = None;
                        persist_app_settings_async(s);
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::Desktop(
                                DesktopCommand::StartMcpServer {
                                    host: addr.ip().to_string(),
                                    port: addr.port(),
                                },
                            ));
                        } else {
                            s.desktop.mcp_server.running = true;
                            s.desktop.mcp_server.bound_addr = Some(addr.to_string());
                            s.desktop.mcp_server.endpoint_url = Some(format!("http://{addr}/mcp"));
                        }
                    }
                    Err(err) => {
                        s.desktop.mcp_server.enabled = false;
                        s.desktop.mcp_server.running = false;
                        s.desktop.mcp_server.last_error = Some(err);
                    }
                }
            } else {
                s.desktop.mcp_server.enabled = false;
                s.desktop.mcp_server.last_error = None;
                persist_app_settings_async(s);
                if let Some(worker) = &s.worker {
                    let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StopMcpServer));
                } else {
                    s.desktop.mcp_server.running = false;
                    s.desktop.mcp_server.bound_addr = None;
                    s.desktop.mcp_server.endpoint_url = None;
                }
            }
        },
    );

    let host_input = TextInput::new(&mcp.host_edit)
        .label("Local MCP host address")
        .placeholder("127.0.0.1")
        .width(if compact { None } else { Some(180.0) })
        .on_edit(|s: &mut AppState| &mut s.desktop.mcp_server.host_edit)
        .build(k)
        .key("settings/mcp-host-input");

    let port_input = TextInput::new(&mcp.port_edit)
        .label("Local MCP port")
        .placeholder("7460 (0 = auto)")
        .width(if compact { None } else { Some(110.0) })
        .on_edit(|s: &mut AppState| &mut s.desktop.mcp_server.port_edit)
        .build(k)
        .key("settings/mcp-port-input");

    let apply_btn = Button::new(if mcp.running {
        "Apply & Restart"
    } else {
        "Apply"
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .press_on_return(true)
    .on_press(|s: &mut AppState, tx: &mut Tx| {
        match validate_mcp_bind_input(
            &s.desktop.mcp_server.host_edit.text,
            &s.desktop.mcp_server.port_edit.text,
        ) {
            Ok(addr) => {
                s.desktop.mcp_server.last_error = None;
                persist_app_settings_async(s);
                if s.desktop.mcp_server.enabled {
                    if let Some(worker) = &s.worker {
                        let _ =
                            worker.send(WorkerCommand::Desktop(DesktopCommand::StartMcpServer {
                                host: addr.ip().to_string(),
                                port: addr.port(),
                            }));
                    } else {
                        s.desktop.mcp_server.running = true;
                        s.desktop.mcp_server.bound_addr = Some(addr.to_string());
                        s.desktop.mcp_server.endpoint_url = Some(format!("http://{addr}/mcp"));
                    }
                }
                tx.announce(
                    format!("Saved local MCP bind address {addr}"),
                    LiveRegion::Polite,
                );
            }
            Err(err) => {
                s.desktop.mcp_server.last_error = Some(err.clone());
                tx.announce(err, LiveRegion::Assertive);
            }
        }
    })
    .build(k)
    .key("settings/mcp-apply-btn");

    let bind_controls = col()
        .key("settings/mcp-bind-wrap")
        .w_full()
        .gap(6.0)
        .child(
            row()
                .key("settings/mcp-bind-inputs")
                .w_full()
                .gap(8.0)
                .items_center()
                .flex_wrap()
                .child(host_input)
                .child(port_input)
                .child(apply_btn),
        )
        .child(
            text("Loopback only (127.0.0.1, ::1, or localhost). Port 0 selects any free port automatically.")
                .key("settings/mcp-bind-help")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let has_token = mcp.bearer_token.is_some();
    let token_controls = col()
        .key("settings/mcp-token-wrap")
        .w_full()
        .gap(6.0)
        .items_start()
        .child(
            text(mcp.masked_token.as_str())
                .key("settings/mcp-token-masked")
                .font(ext.secret_mono)
                .color(k.c.text_strong)
                .truncate()
                .w_full(),
        )
        .child(
            row()
                .key("settings/mcp-token-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    scroll_safe_disabled(
                        Button::new("Copy Token")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::COPY)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(tok) = s.desktop.mcp_server.bearer_token.clone() {
                                    let secs = configured_clipboard_clear_secs();
                                    crate::desktop::security::copy_secret_with_countdown(
                                        s,
                                        "Local MCP bearer token",
                                        tok.expose_secret(),
                                        secs,
                                        tx,
                                    );
                                }
                            }),
                        !has_token,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/mcp-copy-token-btn"),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new("Rotate Token")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::REFRESH_CW)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::Desktop(
                                        DesktopCommand::RotateMcpToken,
                                    ));
                                    tx.announce(
                                        "Rotating local MCP bearer token",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/mcp-rotate-token-btn"),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new("Copy MCP Client Config")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::COPY)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(tok) = s.desktop.mcp_server.bearer_token.clone() {
                                    let endpoint = s.desktop.mcp_server.display_endpoint_url();
                                    let json = render_mcp_client_config_json(
                                        &endpoint,
                                        tok.expose_secret(),
                                    );
                                    let secs = configured_clipboard_clear_secs();
                                    crate::desktop::security::copy_secret_with_countdown(
                                        s,
                                        "MCP client config JSON",
                                        &json,
                                        secs,
                                        tx,
                                    );
                                }
                            }),
                        !has_token,
                        ButtonVariant::Contrast,
                        k,
                    )
                    .build(k)
                    .key("settings/mcp-copy-config-btn"),
                ),
        )
        .child(
            text("Stored in your OS keystore per vault. Secret values are never exposed over MCP without explicit approval.")
                .key("settings/mcp-token-help")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let stdio_value = col()
        .key("settings/mcp-copy")
        .w_full()
        .gap(6.0)
        .items_start()
        .child(
            text("Prefer stdio? Run `arxiph-mcp --pair-ipc` (or `arx seats pair-mcp`) to pair a local stdio MCP process with this window.")
                .key("settings/mcp-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            Button::new("Copy Pair Command")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::COPY)
                .press_on_return(true)
                .on_press(|_s: &mut AppState, tx: &mut Tx| {
                    tx.copy("arxiph-mcp --pair-ipc");
                    tx.announce("Copied arxiph-mcp pairing command", LiveRegion::Polite);
                })
                .build(k)
                .key("settings/mcp-copy-cmd-btn"),
        );

    let mut card = field_card("settings/mcp-card")
        .title("Local MCP Server")
        .gap(10.0)
        .child(enable_row)
        .child(
            field_row("settings/mcp-status-row", "Status", status_block)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        );

    if let Some(err) = &mcp.last_error {
        card = card.child(
            Callout::danger()
                .title("Local MCP Server Error")
                .description(err.as_str())
                .build(k)
                .key("settings/mcp-error-callout"),
        );
    }

    card.child(row_hairline("settings/mcp-div-1", k))
        .child(
            field_row("settings/mcp-bind-row", "Address & Port", bind_controls)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/mcp-div-2", k))
        .child(
            field_row("settings/mcp-token-row", "Bearer Token", token_controls)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/mcp-div-3", k))
        .child(
            field_row("settings/mcp-row", "Stdio Option", stdio_value)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .build(k, ext)
}

fn build_privacy_and_erasure_card(has_worker: bool, k: &Kit, ext: &ArxiphExt) -> El {
    field_card("settings/privacy-card")
        .title("Privacy & Cloud Data (Private Base)")
        .gap(10.0)
        .child(
            text("Inspect what opaque metadata Private Base holds for your account, preview a dry-run erasure, or permanently erase cloud relay/VD state.")
                .key("settings/privacy-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("settings/privacy-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    scroll_safe_disabled(
                        Button::new("Inspect Server Metadata")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::INFO)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker.send(WorkerCommand::FetchServerMetadataReport);
                                    tx.announce(
                                        "Fetching Private Base server metadata report",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/privacy-metadata-btn"),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new("Preview Cloud Erasure (Dry Run)")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(worker) = &s.worker {
                                    let _ = worker
                                        .send(WorkerCommand::EraseCloudAccount { dry_run: true });
                                    tx.announce(
                                        "Running cloud erasure dry-run preview",
                                        LiveRegion::Polite,
                                    );
                                }
                            }),
                        !has_worker,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("settings/privacy-dryrun-btn"),
                )
                .child(
                    scroll_safe_disabled(
                        Button::new("Erase Cloud Account")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::TRASH)
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                if let Some(u) = s.unlocked_mut() {
                                    u.security_prompt
                                        .open(SecurityPromptKind::ConfirmEraseCloudAccount);
                                }
                                tx.announce(
                                    "Confirm permanent cloud account erasure",
                                    LiveRegion::Assertive,
                                );
                            }),
                        !has_worker,
                        ButtonVariant::Danger,
                        k,
                    )
                    .build(k)
                    .key("settings/privacy-erase-btn"),
                ),
        )
        .build(k, ext)
}

pub(crate) fn mount_security_prompt_dialog(
    unlocked: &ZeroizingVaultState,
    has_worker: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let prompt = &unlocked.security_prompt;
    match prompt.kind {
        SecurityPromptKind::None => {}
        SecurityPromptKind::ChangeMasterPassword => {
            let mut body = col().key("settings/pw-modal/body").w_full().gap(10.0);
            if let Some(err) = &prompt.error_message {
                body = body.child(
                    Callout::danger()
                        .title("Validation Error")
                        .description(err.clone())
                        .role("alert")
                        .build(k)
                        .key("settings/pw-modal/error"),
                );
            }
            body = body
                .child(
                    Field::new()
                        .label("Current Master Password")
                        .control(
                            TextInput::new(&prompt.current_password_edit)
                                .secure()
                                .label("Current Master Password")
                                .placeholder("Enter current master password")
                                .width(None)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.security_prompt.current_password_edit)
                                })
                                .build(k)
                                .key("settings/pw-modal/current-input"),
                        )
                        .build(k)
                        .key("settings/pw-modal/current-field"),
                )
                .child(
                    Field::new()
                        .label("New Master Password")
                        .control(
                            TextInput::new(&prompt.new_password_edit)
                                .secure()
                                .label("New Master Password")
                                .placeholder("Enter new master password")
                                .width(None)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.security_prompt.new_password_edit)
                                })
                                .build(k)
                                .key("settings/pw-modal/new-input"),
                        )
                        .build(k)
                        .key("settings/pw-modal/new-field"),
                )
                .child(
                    Field::new()
                        .label("Confirm New Master Password")
                        .control(
                            TextInput::new(&prompt.confirm_password_edit)
                                .secure()
                                .label("Confirm New Master Password")
                                .placeholder("Re-enter new master password")
                                .width(None)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.security_prompt.confirm_password_edit)
                                })
                                .build(k)
                                .key("settings/pw-modal/confirm-input"),
                        )
                        .build(k)
                        .key("settings/pw-modal/confirm-field"),
                );

            let footer = row()
                .key("settings/pw-modal/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                        })
                        .build(k)
                        .key("settings/pw-modal/cancel-btn"),
                )
                .child(
                    Button::new("Rotate Master Password")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_worker)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let Some(u) = s.unlocked_mut() else {
                                return;
                            };
                            let cur = u.security_prompt.current_password_edit.text.clone();
                            let next = u.security_prompt.new_password_edit.text.clone();
                            let confirm = u.security_prompt.confirm_password_edit.text.clone();
                            if cur.is_empty() || next.is_empty() {
                                u.security_prompt.error_message = Some(
                                    "Enter both your current and new master passwords.".to_owned(),
                                );
                                return;
                            }
                            if next != confirm {
                                u.security_prompt.error_message =
                                    Some("New master passwords do not match.".to_owned());
                                return;
                            }
                            u.security_prompt.clear_and_close();
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::ChangeMasterPassword {
                                    current: secret_string(cur),
                                    next: secret_string(next),
                                });
                                tx.announce(
                                    "Rotating master password via Argon2id",
                                    LiveRegion::Polite,
                                );
                            }
                        })
                        .build(k)
                        .key("settings/pw-modal/submit-btn"),
                );

            Dialog::new("settings/pw-modal", "Change Master Password")
                .content_key("settings/pw-modal")
                .description(
                    "Re-wraps your local vault key with Argon2id without touching clipboard history.",
                )
                .open(true)
                .width(440.0)
                .fit()
                .body_padded(true)
                .child(body)
                .footer(footer)
                .on_close(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt.clear_and_close();
                    }
                })
                .build(k, layer);
        }
        SecurityPromptKind::EnrollBiometric => {
            let mut body = col().key("settings/bio-modal/body").w_full().gap(10.0);
            if let Some(err) = &prompt.error_message {
                body = body.child(
                    Callout::danger()
                        .title("Validation Error")
                        .description(err.clone())
                        .role("alert")
                        .build(k)
                        .key("settings/bio-modal/error"),
                );
            }
            body = body.child(
                Field::new()
                    .label("Current Master Password")
                    .control(
                        TextInput::new(&prompt.current_password_edit)
                            .secure()
                            .label("Current Master Password")
                            .placeholder("Confirm master password to authorize biometrics")
                            .width(None)
                            .on_edit_opt(|s: &mut AppState| {
                                s.unlocked_mut()
                                    .map(|u| &mut u.security_prompt.current_password_edit)
                            })
                            .build(k)
                            .key("settings/bio-modal/current-input"),
                    )
                    .build(k)
                    .key("settings/bio-modal/current-field"),
            );

            let footer = row()
                .key("settings/bio-modal/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                        })
                        .build(k)
                        .key("settings/bio-modal/cancel-btn"),
                )
                .child(
                    Button::new("Authorize & Enroll")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_worker)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let Some(u) = s.unlocked_mut() else {
                                return;
                            };
                            let pw = u.security_prompt.current_password_edit.text.clone();
                            if pw.is_empty() {
                                u.security_prompt.error_message = Some(
                                    "Enter your master password to authorize biometric enrollment."
                                        .to_owned(),
                                );
                                return;
                            }
                            u.security_prompt.clear_and_close();
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::EnrollBiometric {
                                    current_password: secret_string(pw),
                                });
                                tx.announce("Enrolling OS biometric unlock", LiveRegion::Polite);
                            }
                        })
                        .build(k)
                        .key("settings/bio-modal/submit-btn"),
                );

            Dialog::new("settings/bio-modal", "Enroll OS Biometric Unlock")
                .content_key("settings/bio-modal")
                .description(
                    "Confirm your master password directly in this secure dialog to enroll biometric unlock.",
                )
                .open(true)
                .width(420.0)
                .fit()
                .body_padded(true)
                .child(body)
                .footer(footer)
                .on_close(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt.clear_and_close();
                    }
                })
                .build(k, layer);
        }
        SecurityPromptKind::ShareAccountPassword => {
            let mut body = col().key("settings/share-pw-modal/body").w_full().gap(10.0);
            if let Some(err) = &prompt.error_message {
                body = body.child(
                    Callout::danger()
                        .title("Validation Error")
                        .description(err.clone())
                        .role("alert")
                        .build(k)
                        .key("settings/share-pw-modal/error"),
                );
            }
            body = body.child(
                Field::new()
                    .label("Master Password")
                    .control(
                        TextInput::new(&prompt.current_password_edit)
                            .secure()
                            .label("Master Password")
                            .placeholder("The master password you use on this device")
                            .width(None)
                            .on_edit_opt(|s: &mut AppState| {
                                s.unlocked_mut()
                                    .map(|u| &mut u.security_prompt.current_password_edit)
                            })
                            .build(k)
                            .key("settings/share-pw-modal/current-input"),
                    )
                    .build(k)
                    .key("settings/share-pw-modal/current-field"),
            );
            let footer = row()
                .key("settings/share-pw-modal/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                        })
                        .build(k)
                        .key("settings/share-pw-modal/cancel-btn"),
                )
                .child(
                    Button::new("Continue")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_worker)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let Some(u) = s.unlocked_mut() else {
                                return;
                            };
                            let pw = u.security_prompt.current_password_edit.text.clone();
                            if pw.is_empty() {
                                u.security_prompt.error_message =
                                    Some("Enter your master password.".to_owned());
                                return;
                            }
                            u.security_prompt.clear_and_close();
                            if let Some(worker) = &s.worker {
                                let _ =
                                    worker.send(WorkerCommand::CreateDeviceInviteWithPassword {
                                        password: secret_string(pw),
                                    });
                                tx.announce("Creating device invite", LiveRegion::Polite);
                            }
                        })
                        .build(k)
                        .key("settings/share-pw-modal/submit-btn"),
                );
            Dialog::new("settings/share-pw-modal", "Confirm Your Master Password")
                .content_key("settings/share-pw-modal")
                .description(
                    "Your new device will use this same master password. Confirm it once so Arxiph can share it securely with your devices.",
                )
                .open(true)
                .width(420.0)
                .fit()
                .body_padded(true)
                .child(body)
                .footer(footer)
                .on_close(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt.clear_and_close();
                    }
                })
                .build(k, layer);
        }
        SecurityPromptKind::EnrollPin => {
            let mut body = col().key("settings/pin-modal/body").w_full().gap(10.0);
            if let Some(err) = &prompt.error_message {
                body = body.child(
                    Callout::danger()
                        .title("Validation Error")
                        .description(err.clone())
                        .role("alert")
                        .build(k)
                        .key("settings/pin-modal/error"),
                );
            }
            body = body
                .child(
                    Field::new()
                        .label("Current Master Password")
                        .control(
                            TextInput::new(&prompt.current_password_edit)
                                .secure()
                                .label("Current Master Password")
                                .placeholder("Confirm master password to authorize the PIN")
                                .width(None)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.security_prompt.current_password_edit)
                                })
                                .build(k)
                                .key("settings/pin-modal/current-input"),
                        )
                        .build(k)
                        .key("settings/pin-modal/current-field"),
                )
                .child(
                    Field::new()
                        .label("New PIN")
                        .control(
                            TextInput::new(&prompt.new_password_edit)
                                .secure()
                                .label("New PIN")
                                .placeholder("6 to 16 digits")
                                .width(None)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.security_prompt.new_password_edit)
                                })
                                .build(k)
                                .key("settings/pin-modal/pin-input"),
                        )
                        .build(k)
                        .key("settings/pin-modal/pin-field"),
                )
                .child(
                    Field::new()
                        .label("Confirm PIN")
                        .control(
                            TextInput::new(&prompt.confirm_password_edit)
                                .secure()
                                .label("Confirm PIN")
                                .placeholder("Repeat the PIN")
                                .width(None)
                                .on_edit_opt(|s: &mut AppState| {
                                    s.unlocked_mut()
                                        .map(|u| &mut u.security_prompt.confirm_password_edit)
                                })
                                .build(k)
                                .key("settings/pin-modal/confirm-input"),
                        )
                        .build(k)
                        .key("settings/pin-modal/confirm-field"),
                );

            let footer = row()
                .key("settings/pin-modal/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                        })
                        .build(k)
                        .key("settings/pin-modal/cancel-btn"),
                )
                .child(
                    Button::new("Enable PIN")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_worker)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let Some(u) = s.unlocked_mut() else {
                                return;
                            };
                            let pw = u.security_prompt.current_password_edit.text.clone();
                            let pin = u.security_prompt.new_password_edit.text.clone();
                            let confirm = u.security_prompt.confirm_password_edit.text.clone();
                            if pw.is_empty() {
                                u.security_prompt.error_message = Some(
                                    "Enter your master password to authorize the PIN.".to_owned(),
                                );
                                return;
                            }
                            let pin_secret = secret_string(pin);
                            if let Err(message) = arxiph_platform::unlock::validate_pin(&pin_secret)
                            {
                                u.security_prompt.error_message = Some(message);
                                return;
                            }
                            if arxiph_crypto::secret::ExposeSecret::expose_secret(&pin_secret)
                                != confirm.as_str()
                            {
                                u.security_prompt.error_message =
                                    Some("The PINs do not match.".to_owned());
                                return;
                            }
                            u.security_prompt.clear_and_close();
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::EnrollPin {
                                    current_password: secret_string(pw),
                                    pin: pin_secret,
                                });
                                tx.announce("Enabling PIN unlock", LiveRegion::Polite);
                            }
                        })
                        .build(k)
                        .key("settings/pin-modal/submit-btn"),
                );

            Dialog::new("settings/pin-modal", "Set Up PIN Unlock")
                .content_key("settings/pin-modal")
                .description(
                    "After 5 wrong PINs, the master password is required and the PIN is removed.",
                )
                .open(true)
                .width(420.0)
                .fit()
                .body_padded(true)
                .child(body)
                .footer(footer)
                .on_close(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt.clear_and_close();
                    }
                })
                .build(k, layer);
        }
        SecurityPromptKind::EnrollPasskeyPrf => {
            let mut body = col().key("settings/prf-modal/body").w_full().gap(10.0);
            if let Some(err) = &prompt.error_message {
                body = body.child(
                    Callout::danger()
                        .title("Validation Error")
                        .description(err.clone())
                        .role("alert")
                        .build(k)
                        .key("settings/prf-modal/error"),
                );
            }
            body = body.child(
                Field::new()
                    .label("Current Master Password")
                    .control(
                        TextInput::new(&prompt.current_password_edit)
                            .secure()
                            .label("Current Master Password")
                            .placeholder("Confirm master password to enroll security key")
                            .width(None)
                            .on_edit_opt(|s: &mut AppState| {
                                s.unlocked_mut()
                                    .map(|u| &mut u.security_prompt.current_password_edit)
                            })
                            .build(k)
                            .key("settings/prf-modal/current-input"),
                    )
                    .build(k)
                    .key("settings/prf-modal/current-field"),
            );

            let footer = row()
                .key("settings/prf-modal/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                        })
                        .build(k)
                        .key("settings/prf-modal/cancel-btn"),
                )
                .child(
                    Button::new("Authorize & Enroll")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_worker)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let Some(u) = s.unlocked_mut() else {
                                return;
                            };
                            let pw = u.security_prompt.current_password_edit.text.clone();
                            if pw.is_empty() {
                                u.security_prompt.error_message = Some(
                                    "Enter your master password to authorize security key enrollment."
                                        .to_owned(),
                                );
                                return;
                            }
                            u.security_prompt.clear_and_close();
                            u.passkey_enrolling = true;
                            let now = s.clock;
                            if let Some(u) = s.unlocked_mut() {
                                u.set_toast("Touch your security key now", now, tx);
                            }
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::EnrollPasskeyPrf {
                                    rp_id: ARXIPH_UNLOCK_RP_ID.to_owned(),
                                    current_password: Some(secret_string(pw)),
                                });
                                tx.announce("Touch your security key now", LiveRegion::Polite);
                            }
                        })
                        .build(k)
                        .key("settings/prf-modal/submit-btn"),
                );

            Dialog::new("settings/prf-modal", "Enroll Security Key (PRF)")
                .content_key("settings/prf-modal")
                .description(
                    "Confirm your master password directly in this secure dialog to enroll a FIDO2 hardware security key.",
                )
                .open(true)
                .width(420.0)
                .fit()
                .body_padded(true)
                .child(body)
                .footer(footer)
                .on_close(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt.clear_and_close();
                    }
                })
                .build(k, layer);
        }
        SecurityPromptKind::ConfirmEraseCloudAccount => {
            let body = col()
                .key("settings/erase-modal/body")
                .w_full()
                .gap(10.0)
                .child(
                    Callout::danger()
                        .title("Permanent Cloud Erasure")
                        .description(
                            "This permanently deletes your Private Base Virtual Device streams, \
                             relay metadata, and local vault files on confirmation. Run a Dry Run \
                             or export a backup first if you need a copy.",
                        )
                        .role("alert")
                        .build(k)
                        .key("settings/erase-modal/warning"),
                );

            let footer = row()
                .key("settings/erase-modal/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                        })
                        .build(k)
                        .key("settings/erase-modal/cancel-btn"),
                )
                .child(
                    Button::new("Permanently Erase Account")
                        .variant(ButtonVariant::Danger)
                        .icon(&icons::raw::TRASH)
                        .disabled(!has_worker)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.security_prompt.clear_and_close();
                            }
                            if let Some(worker) = &s.worker {
                                let _ = worker
                                    .send(WorkerCommand::EraseCloudAccount { dry_run: false });
                                tx.announce(
                                    "Submitting cloud account erasure request",
                                    LiveRegion::Assertive,
                                );
                            }
                        })
                        .build(k)
                        .key("settings/erase-modal/confirm-btn"),
                );

            Dialog::new("settings/erase-modal", "Erase Cloud Account?")
                .content_key("settings/erase-modal")
                .description("This action cannot be undone once confirmed by the server.")
                .open(true)
                .width(440.0)
                .fit()
                .body_padded(true)
                .child(body)
                .footer(footer)
                .on_close(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.security_prompt.clear_and_close();
                    }
                })
                .build(k, layer);
        }
    }
}

fn import_export_section(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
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
    ext: &ArxiphExt,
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
        format!("v{}", crate::desktop_updater::app_version()),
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
            "ML-KEM-1024 (CNSA 2.0 default) · X-Wing (ML-KEM-768)",
            "Post-quantum key encapsulation for vaults, sharing, agent seats, sends, requests, and local IPC.",
            label_w,
            compact,
            k,
        ))
        .child(row_hairline("settings/pq-div-1", k))
        .child(pq_row(
            "settings/pq-sig",
            "Signatures",
            "ML-DSA-87 (CNSA 2.0) · ML-DSA-65 + Ed25519 · ML-DSA-65 Passkeys",
            "Post-quantum signatures for vault exports, key handoffs, passkeys (default on), and audit evidence.",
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

    vec![
        about_card,
        software_update_card(state, label_w, compact, k, ext),
        pq_card,
    ]
}

/// Settings > About "Software Update": status, automatic-check switch, "Check for Updates" and
/// (once an update is staged) "Restart to Update".
fn software_update_card(
    state: &AppState,
    label_w: f32,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    use crate::desktop_updater::{self, UpdateUiPhase};

    let update = &state.desktop.update;
    let available = !matches!(update.phase, UpdateUiPhase::Unavailable);
    let status_color = match update.phase {
        UpdateUiPhase::Failed { .. } => k.c.danger.fg,
        UpdateUiPhase::Ready { .. } | UpdateUiPhase::ManualUpdate { .. } => k.c.text_accent,
        _ => k.c.text_muted,
    };

    let mut status = col().key("settings/update-status").w_full().gap(6.0).child(
        text(update.summary())
            .key("settings/update-status-text")
            .role("status")
            .font(k.ty.ui_compact)
            .color(status_color)
            .wrap()
            .w_full(),
    );
    if let Some(fraction) = update.progress() {
        status = status.child(
            el().key("settings/update-progress")
                .role("progressbar")
                .label("Update download progress")
                .a11y_value(format!("{:.0}%", fraction * 100.0))
                .w_full()
                .h(4.0)
                .radius(2.0)
                .fill(k.c.layer_03)
                .child(
                    el().key("settings/update-progress-fill")
                        .w_frac(fraction.clamp(0.0, 1.0))
                        .h_full()
                        .radius(2.0)
                        .fill(k.c.icon_accent),
                ),
        );
    }

    let auto = switch_row(
        "settings/update-auto-row",
        "settings/update-auto-switch",
        "Check for updates automatically",
        update.auto_check,
        !available,
        compact,
        k,
        |s: &mut AppState| {
            let enabled = !s.desktop.update.auto_check;
            s.desktop.update.auto_check = enabled;
            desktop_updater::set_auto_check(enabled);
            persist_app_settings_async(s);
        },
    );

    let mut actions = row()
        .key("settings/update-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center();
    if update.ready_version().is_some() {
        actions = actions.child(
            Button::new("Restart to Update")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::DOWNLOAD)
                .press_on_return(true)
                .on_press(|_: &mut AppState, tx: &mut Tx| {
                    tx.announce(
                        "Installing the update and restarting Arxiph",
                        LiveRegion::Polite,
                    );
                    desktop_updater::restart_to_update();
                })
                .build(k)
                .key("settings/update-restart-btn"),
        );
    }
    let check_disabled = !available || update.busy();
    actions = actions.child(
        scroll_safe_disabled(
            Button::new("Check for Updates")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::REFRESH_CW)
                .press_on_return(true)
                .on_press(|_: &mut AppState, tx: &mut Tx| {
                    tx.announce("Checking for updates", LiveRegion::Polite);
                    desktop_updater::check_now();
                }),
            check_disabled,
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("settings/update-check-btn"),
    );

    field_card("settings/update-card")
        .title("Software Update")
        .gap(10.0)
        .child(
            field_row("settings/update-row", "Status", status)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/update-div", k))
        .child(auto)
        .child(actions)
        .build(k, ext)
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
    let value = col()
        .key(format!("{key}/copy"))
        .w_full()
        .gap(2.0)
        .child(
            text(headline)
                .key(format!("{key}/headline"))
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text(detail)
                .key(format!("{key}/detail"))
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
    let mut sw_builder = Switch::new(checked)
        .key(switch_key)
        .label(label)
        .hide_label()
        .disabled(disabled)
        .on_toggle(on_toggle);
    if disabled {
        // Avoid Rune's offscreen `layer_opacity` dim wrapper on compact disabled switches inside
        // scrollers; `Switch::standard()` uses flat disabled fill/border tokens instead.
        sw_builder = sw_builder.standard();
    }
    let mut sw = sw_builder.build(k);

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
            .key(format!("{row_key}/label"))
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
        SettingsSection::Agents => 2,
        SettingsSection::SyncAndDevices => 3,
        SettingsSection::ImportExport => 4,
        SettingsSection::Account => 5,
        SettingsSection::About => 6,
    }
}

#[inline]
const fn settings_section_from_index(idx: usize) -> SettingsSection {
    match idx {
        1 => SettingsSection::Security,
        2 => SettingsSection::Agents,
        3 => SettingsSection::SyncAndDevices,
        4 => SettingsSection::ImportExport,
        5 => SettingsSection::Account,
        6 => SettingsSection::About,
        _ => SettingsSection::Appearance,
    }
}

#[inline]
const fn settings_section_label(section: SettingsSection) -> &'static str {
    match section {
        SettingsSection::Appearance => "Appearance",
        SettingsSection::Security => "Security",
        SettingsSection::Agents => "Agents",
        SettingsSection::SyncAndDevices => "Sync & Devices",
        SettingsSection::ImportExport => "Import & Export",
        SettingsSection::Account => crate::contacts_strings::SETTINGS_TAB_ACCOUNT,
        SettingsSection::About => "About",
    }
}

/// Ask the worker for the data a Settings tab shows when the tab is picked.
fn refresh_settings_section(s: &AppState, section: SettingsSection) {
    let Some(worker) = &s.worker else {
        return;
    };
    let cmd = match section {
        SettingsSection::SyncAndDevices => WorkerCommand::RefreshSyncStatus,
        SettingsSection::Security => WorkerCommand::RefreshRecoveryCenter,
        SettingsSection::Account => {
            // Refresh (snapshot) plus the hosted-auth sign-in methods, which need the network.
            let _ = worker.send(WorkerCommand::Contacts(
                crate::contacts_state::ContactsCommand::Refresh,
            ));
            WorkerCommand::Contacts(crate::contacts_state::ContactsCommand::RefreshAccount)
        }
        SettingsSection::Agents => {
            WorkerCommand::Contacts(crate::contacts_state::ContactsCommand::Refresh)
        }
        SettingsSection::Appearance | SettingsSection::ImportExport | SettingsSection::About => {
            return;
        }
    };
    let _ = worker.send(cmd);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_section_index_round_trip() {
        let sections = [
            SettingsSection::Appearance,
            SettingsSection::Security,
            SettingsSection::Agents,
            SettingsSection::SyncAndDevices,
            SettingsSection::ImportExport,
            SettingsSection::Account,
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
