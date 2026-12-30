// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Global shortcuts (`App::global_shortcut_named`), `ShortcutRecorder` validation, native OS menu
//! bar items (`App::menu_item`), and platform-aware window chrome (`App::chrome`).

use rune::{App, Chrome, MenuItem, Shortcut, ShortcutError, Tx};

use crate::desktop::{quick_access, security, tray};
use crate::desktop_state::{
    DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT, LOCK_SHORTCUT_ID,
    QUICK_ACCESS_SHORTCUT_ID,
};
use crate::state::{AppState, NavSection, SettingsSection};

/// Normalize a cross-platform accelerator string (accepting `"CmdOrCtrl"` / `"CommandOrControl"`
/// from Electron/CiphArx defaults) into Rune's `Shortcut::from_str` syntax (`"mod+..."`).
#[must_use]
pub fn to_rune_accelerator(accelerator: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for raw in accelerator.split('+') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let mapped = match lower.as_str() {
            "cmdorctrl" | "commandorcontrol" | "cmdorcontrol" => "mod".to_owned(),
            other => other.to_owned(),
        };
        parts.push(mapped);
    }
    parts.join("+")
}

/// Parse a CiphArx or Rune accelerator string into a validated [`rune::Shortcut`].
pub fn parse_accelerator(accelerator: &str) -> Result<Shortcut, ShortcutError> {
    let normalized = to_rune_accelerator(accelerator);
    normalized.parse::<Shortcut>()
}

/// Validate a proposed shortcut change from a `ShortcutRecorder` against the sibling shortcut's
/// current accelerator to prevent in-app collisions.
pub fn validate_shortcut_change(
    sibling_accelerator: &str,
    proposed: Option<&Shortcut>,
) -> Result<Option<String>, ShortcutError> {
    let Some(shortcut) = proposed else {
        return Ok(None);
    };
    shortcut.require_modifier()?;
    if let Ok(sibling) = parse_accelerator(sibling_accelerator)
        && &sibling == shortcut
    {
        return Err(ShortcutError::Conflict);
    }
    Ok(Some(shortcut.to_string()))
}

/// Startup global shortcut handler for Quick Access (`QUICK_ACCESS_SHORTCUT_ID`).
pub fn handle_quick_access_shortcut(state: &mut AppState, tx: &mut Tx) {
    tx.focus_window("main");
    quick_access::toggle(state, tx);
}

/// Startup global shortcut handler for Lock Vault (`LOCK_SHORTCUT_ID`).
pub fn handle_lock_shortcut(state: &mut AppState, tx: &mut Tx) {
    if state.session.is_unlocked() {
        state.lock(tx);
        tray::sync_active_tray_menu(
            false,
            &state.desktop.shortcuts.quick_access_accelerator,
            &state.desktop.shortcuts.lock_accelerator,
        );
    }
}

/// Register CiphArx's named global shortcuts (`App::global_shortcut_named`) on `app`.
#[must_use]
pub fn register_global_shortcuts(
    app: App<AppState>,
    quick_access_accel: &str,
    lock_accel: &str,
) -> App<AppState> {
    let qa_norm = to_rune_accelerator(quick_access_accel);
    let lock_norm = to_rune_accelerator(lock_accel);
    app.global_shortcut_named(
        &qa_norm,
        QUICK_ACCESS_SHORTCUT_ID,
        "Open CiphArx Quick Access",
        handle_quick_access_shortcut,
    )
    .global_shortcut_named(
        &lock_norm,
        LOCK_SHORTCUT_ID,
        "Lock CiphArx Vault",
        handle_lock_shortcut,
    )
}

/// Platform-appropriate [`rune::Chrome`] configuration:
/// - macOS: full-size content under a transparent `38 pt` titlebar with vertically centered
///   traffic-light inset (`(14.0, 12.0)`) and `.window_drag()` regions.
/// - Linux & Windows: native server-side / standard OS window decorations so Wayland/X11 SSD and
///   Win32 window frames remain idiomatic.
#[must_use]
pub const fn desktop_chrome() -> Chrome {
    #[cfg(target_os = "macos")]
    {
        Chrome {
            full_size_content: true,
            traffic_lights: Some((14.0, 12.0)),
            drag_regions: true,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Chrome {
            full_size_content: false,
            traffic_lights: None,
            drag_regions: false,
        }
    }
}

/// OS-appropriate keyboard shortcut hint (`"⌘K"` on macOS, `"Ctrl+K"` on Linux/Windows).
#[must_use]
pub fn format_shortcut_hint(key: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        format!("⌘{key}")
    }
    #[cfg(not(target_os = "macos"))]
    {
        format!("Ctrl+{key}")
    }
}

/// Build CiphArx's native menu bar items (`Vault` top-level menu).
#[must_use]
pub fn build_native_menu_items() -> Vec<MenuItem<AppState>> {
    let mut quick_item = MenuItem::new("Quick Access", |s: &mut AppState, tx: &mut Tx| {
        quick_access::toggle(s, tx);
    })
    .id("cipharx.menu.quick-access")
    .menu("Vault");
    if let Ok(sc) = parse_accelerator(DEFAULT_QUICK_ACCESS_SHORTCUT) {
        quick_item = quick_item.key_equivalent(sc);
    }

    let mut lock_item = MenuItem::new("Lock Vault", |s: &mut AppState, tx: &mut Tx| {
        if s.session.is_unlocked() {
            s.lock(tx);
            tray::sync_active_tray_menu(
                false,
                &s.desktop.shortcuts.quick_access_accelerator,
                &s.desktop.shortcuts.lock_accelerator,
            );
        }
    })
    .id("cipharx.menu.lock-vault")
    .menu("Vault");
    if let Ok(sc) = parse_accelerator(DEFAULT_LOCK_SHORTCUT) {
        lock_item = lock_item.key_equivalent(sc);
    }

    let appearance_item = MenuItem::new("Appearance...", |s: &mut AppState, _tx: &mut Tx| {
        if s.session.is_unlocked() {
            security::close_settings_modal(s);
            s.settings_section = SettingsSection::Appearance;
            s.select_nav(NavSection::Settings);
        }
    })
    .id("cipharx.menu.appearance")
    .menu("Vault");

    let mut settings_item = MenuItem::new("Settings...", |s: &mut AppState, _tx: &mut Tx| {
        if s.session.is_unlocked() {
            security::close_settings_modal(s);
            s.select_nav(NavSection::Settings);
        }
    })
    .id("cipharx.menu.security-settings")
    .menu("Vault");
    if let Ok(sc) = parse_accelerator("mod+comma") {
        settings_item = settings_item.key_equivalent(sc);
    }

    let clear_clip_item =
        MenuItem::new("Clear Secret Clipboard", |s: &mut AppState, tx: &mut Tx| {
            security::clear_clipboard_now(s, tx);
        })
        .id("cipharx.menu.clear-clipboard")
        .menu("Vault");

    vec![
        quick_item,
        lock_item,
        MenuItem::separator().menu("Vault"),
        appearance_item,
        settings_item,
        clear_clip_item,
    ]
}

/// Install CiphArx's native menu bar items onto `app` via [`App::menu_item`].
#[must_use]
pub fn register_native_menus(mut app: App<AppState>) -> App<AppState> {
    for item in build_native_menu_items() {
        app = app.menu_item(item);
    }
    app
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_chrome_matches_platform_titlebar_geometry() {
        let chrome = desktop_chrome();
        #[cfg(target_os = "macos")]
        {
            assert!(chrome.full_size_content);
            assert_eq!(chrome.traffic_lights, Some((14.0, 12.0)));
            assert!(chrome.drag_regions);
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!chrome.full_size_content);
            assert_eq!(chrome.traffic_lights, None);
            assert!(!chrome.drag_regions);
        }
    }

    #[test]
    fn format_shortcut_hint_uses_platform_modifier() {
        let hint = format_shortcut_hint("K");
        #[cfg(target_os = "macos")]
        assert_eq!(hint, "⌘K");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(hint, "Ctrl+K");
    }
}
