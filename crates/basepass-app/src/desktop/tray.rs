// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native system tray integration (`rune::Tray` / `TraySpec` / `TrayEvent`) with Linux
//! StatusNotifierItem host detection so closing the window never strands the user without a
//! visible tray icon.

use rune::{CloseResponse, Tray, TrayError, TrayEvent, TrayIcon, TrayItem, TraySpec, Tx};

use crate::desktop::shortcuts::parse_accelerator;
use crate::desktop_state::{DesktopEvent, TrayActionKind};
use crate::state::AppState;
use crate::worker::{WorkerEvent, WorkerInbox};

/// Stable desktop tray identifier (`Id` on Linux SNI, accessibility identifier on macOS).
pub const TRAY_APP_ID: &str = "io.basepass.app";

/// Display title and tooltip prefix for the BasePass system tray icon.
pub const TRAY_TITLE: &str = "BasePass";

/// Stable tray menu item identifiers.
pub const TRAY_MENU_SHOW: &str = "basepass.tray.show";
pub const TRAY_MENU_QUICK_ACCESS: &str = "basepass.tray.quick-access";
pub const TRAY_MENU_LOCK: &str = "basepass.tray.lock";
pub const TRAY_MENU_QUIT: &str = "basepass.tray.quit";

/// Build BasePass's monochrome template tray icon from the canonical P2 Diamond Ring mark
/// (`1x` 22x22 + `2x` 44x44 straight-RGBA bitmaps) with zero runtime file I/O.
#[must_use]
pub fn build_tray_icon() -> TrayIcon {
    let rgba_1x = rasterize_brand_mark_rgba(22);
    let rgba_2x = rasterize_brand_mark_rgba(44);
    TrayIcon::rgba(22, 22, rgba_1x)
        .with_rgba(44, 44, rgba_2x)
        .point_size(22.0, 22.0)
        .template(true)
}

/// Build the native tray menu items reflecting whether the vault is currently unlocked.
#[must_use]
pub fn build_tray_menu(
    vault_unlocked: bool,
    quick_access_accel: &str,
    lock_accel: &str,
) -> Vec<TrayItem> {
    let mut quick_item =
        TrayItem::action(TRAY_MENU_QUICK_ACCESS, "Quick Access").enabled(vault_unlocked);
    if let Ok(sc) = parse_accelerator(quick_access_accel) {
        quick_item = quick_item.key_equivalent(sc);
    }

    let mut lock_item = TrayItem::action(TRAY_MENU_LOCK, "Lock Vault").enabled(vault_unlocked);
    if let Ok(sc) = parse_accelerator(lock_accel) {
        lock_item = lock_item.key_equivalent(sc);
    }

    vec![
        TrayItem::action(TRAY_MENU_SHOW, "Show BasePass"),
        quick_item,
        lock_item,
        TrayItem::Separator,
        TrayItem::action(TRAY_MENU_QUIT, "Quit BasePass"),
    ]
}

/// Pure mapper translating a [`rune::TrayEvent`] into a BasePass [`DesktopEvent`].
#[must_use]
pub fn map_tray_event(event: &TrayEvent) -> Option<DesktopEvent> {
    match event {
        TrayEvent::Activate { .. } => Some(DesktopEvent::TrayAction(TrayActionKind::ShowWindow)),
        TrayEvent::Menu(id) => match id.as_str() {
            TRAY_MENU_SHOW => Some(DesktopEvent::TrayAction(TrayActionKind::ShowWindow)),
            TRAY_MENU_QUICK_ACCESS => {
                Some(DesktopEvent::TrayAction(TrayActionKind::OpenQuickAccess))
            }
            TRAY_MENU_LOCK => Some(DesktopEvent::TrayAction(TrayActionKind::LockVault)),
            TRAY_MENU_QUIT => Some(DesktopEvent::TrayAction(TrayActionKind::Quit)),
            _ => None,
        },
        TrayEvent::HostChanged(shown) => Some(DesktopEvent::TrayHostChanged { shown: *shown }),
        _ => None,
    }
}

/// Window close-request handler (`App::on_close_request`).
///
/// When a system tray host is visibly hosting our icon (`tray_host_shown == Some(true)`), closing
/// the main window lets the app remain resident in the tray (`App::keep_running()`). When no tray
/// host is shown (e.g. GNOME without AppIndicator or headless Linux), closing the window quits
/// cleanly so the user is never stranded with an unreachable background process.
pub fn handle_close_request(state: &mut AppState, tx: &mut Tx) -> CloseResponse {
    if state.desktop.should_keep_running_in_tray() {
        CloseResponse::Close
    } else {
        if state.session.is_unlocked() {
            state.lock(tx);
        }
        tx.quit();
        CloseResponse::Close
    }
}

/// Live OS system tray handle keeping BasePass's tray icon and menu active.
pub struct DesktopTrayHandle {
    tray: Tray,
}

impl std::fmt::Debug for DesktopTrayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopTrayHandle")
            .field("host_shown", &self.tray.host_shown())
            .finish()
    }
}

impl DesktopTrayHandle {
    /// Spawn the OS system tray icon and route every [`TrayEvent`] into `inbox` (waking the
    /// Rune UI thread via `WorkerInbox`).
    pub fn spawn(
        inbox: WorkerInbox,
        vault_unlocked: bool,
        quick_access_accel: &str,
        lock_accel: &str,
    ) -> Result<Self, TrayError> {
        let items = build_tray_menu(vault_unlocked, quick_access_accel, lock_accel);
        let spec = TraySpec::new(TRAY_APP_ID, TRAY_TITLE, build_tray_icon())
            .tooltip("BasePass")
            .menu(items);

        let tray = Tray::new(spec, move |event| {
            if let Some(desktop_ev) = map_tray_event(&event) {
                inbox.push(WorkerEvent::Desktop(desktop_ev));
            }
        })?;

        Ok(Self { tray })
    }

    /// Returns whether a tray host is currently displaying the icon (`Some(true)` on macOS,
    /// probed asynchronously via `org.kde.StatusNotifierWatcher` on Linux).
    #[must_use]
    pub fn host_shown(&self) -> Option<bool> {
        self.tray.host_shown()
    }

    /// Refresh the tray context menu to reflect current lock state and configured shortcuts.
    pub fn sync_menu(&self, vault_unlocked: bool, quick_access_accel: &str, lock_accel: &str) {
        self.tray.set_menu(build_tray_menu(
            vault_unlocked,
            quick_access_accel,
            lock_accel,
        ));
    }
}

/// Rasterize BasePass's monochrome P2 Diamond Ring (`MARK_XS_MONO`) into a `px x px`
/// straight-RGBA template bitmap (white RGB + anti-aliased coverage alpha, `px * px * 4` bytes).
fn rasterize_brand_mark_rgba(px: u32) -> Vec<u8> {
    let coverage = rune::text::icon_coverage(&basepass_theme::brand::MARK_XS_MONO, px);
    let mut rgba = vec![0u8; coverage.len() * 4];
    for (pixel, &alpha) in rgba.as_chunks_mut::<4>().0.iter_mut().zip(&coverage) {
        pixel[0] = 255;
        pixel[1] = 255;
        pixel[2] = 255;
        pixel[3] = alpha;
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_brand_mark_rasterizes_at_1x_and_2x_with_ink() {
        for px in [22u32, 44u32] {
            let rgba = rasterize_brand_mark_rgba(px);
            assert_eq!(rgba.len(), (px as usize) * (px as usize) * 4);
            let lit = rgba.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
            assert!(
                lit > 0,
                "P2 Diamond Ring tray icon rasterized empty at {px}x{px}"
            );
            assert!(
                rgba.as_chunks::<4>()
                    .0
                    .iter()
                    .all(|p| p[0] == 255 && p[1] == 255 && p[2] == 255),
                "template tray bitmap must use pure white RGB channels"
            );
        }
    }
}
