// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native system tray / menu bar integration (`rune::Tray` / `TraySpec` / `TrayEvent`) with
//! synchronized Show/Hide window visibility management across macOS, Windows, and Linux.

use std::cell::{Cell, RefCell};

use rune::{
    AppHandle, CloseResponse, Tray, TrayError, TrayEvent, TrayIcon, TrayItem, TraySpec, Tx,
};

use uuid::Uuid;

use crate::desktop::agent_requests::{AgentRequestChoice, AgentRequestQueue};
use crate::desktop::shortcuts::parse_accelerator;
use crate::desktop::tray_pending::{self, PendingTrayAction, TrayPendingEntry};
use crate::desktop_state::{DesktopEvent, TrayActionKind};
use crate::state::AppState;
use crate::worker::{WorkerEvent, WorkerInbox};

/// Stable per-platform desktop tray identifier matching `packaging/identity.toml`.
#[cfg(target_os = "macos")]
pub const TRAY_APP_ID: &str = "com.arxiph.macos";
#[cfg(target_os = "windows")]
pub const TRAY_APP_ID: &str = "com.arxiph.windows";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub const TRAY_APP_ID: &str = "com.arxiph.linux";

/// Display title and tooltip prefix for the Arxiph system tray icon.
pub const TRAY_TITLE: &str = "Arxiph";

/// Stable tray menu item identifiers.
pub const TRAY_MENU_SHOW: &str = "arxiph.tray.show";
pub const TRAY_MENU_QUICK_ACCESS: &str = "arxiph.tray.quick-access";
pub const TRAY_MENU_LOCK: &str = "arxiph.tray.lock";
pub const TRAY_MENU_QUIT: &str = "arxiph.tray.quit";
/// Disabled "Agent requests (N)" section header.
pub const TRAY_MENU_AGENT_HEADER: &str = "arxiph.tray.agent-header";
/// Prefix of per-request item ids: `arxiph.tray.agent.<uuid>.<choice-slug | unlock>`.
pub const TRAY_MENU_AGENT_PREFIX: &str = "arxiph.tray.agent.";
const TRAY_MENU_AGENT_UNLOCK: &str = "unlock";

/// Menu item id for `action` (a choice slug or `unlock`) on agent request `id`.
#[must_use]
pub fn agent_menu_id(id: Uuid, action: &str) -> String {
    format!("{TRAY_MENU_AGENT_PREFIX}{id}.{action}")
}

fn parse_agent_menu_id(menu_id: &str) -> Option<TrayActionKind> {
    let rest = menu_id.strip_prefix(TRAY_MENU_AGENT_PREFIX)?;
    let (raw_id, action) = rest.rsplit_once('.')?;
    let request_id = Uuid::parse_str(raw_id).ok()?;
    if action == TRAY_MENU_AGENT_UNLOCK {
        return Some(TrayActionKind::UnlockToAnswer { request_id });
    }
    let choice = AgentRequestChoice::from_slug(action)?;
    Some(TrayActionKind::AgentRequest { request_id, choice })
}

/// Disabled "Contact requests (N)" section header.
pub const TRAY_MENU_CONTACTS_HEADER: &str = "arxiph.tray.contacts-header";
/// Disabled "Inbox (N)" section header.
pub const TRAY_MENU_INBOX_HEADER: &str = "arxiph.tray.inbox-header";
/// Prefix of contact request item ids: `arxiph.tray.contact.<token>.<action>`.
pub const TRAY_MENU_CONTACT_PREFIX: &str = "arxiph.tray.contact.";
/// Prefix of Inbox item ids: `arxiph.tray.inbox.<token>.<action>`.
pub const TRAY_MENU_INBOX_PREFIX: &str = "arxiph.tray.inbox.";
/// Locked-vault "Unlock to review" item.
pub const TRAY_MENU_UNLOCK_REVIEW: &str = "arxiph.tray.unlock-review";

/// Menu item id for `action` on the contact request or Inbox entry with `token`.
#[must_use]
pub fn pending_menu_id(prefix: &str, token: u64, action: PendingTrayAction) -> String {
    format!("{prefix}{token:016x}.{}", action.slug())
}

fn parse_pending_menu_id(menu_id: &str) -> Option<TrayActionKind> {
    let (is_contact, rest) = if let Some(rest) = menu_id.strip_prefix(TRAY_MENU_CONTACT_PREFIX) {
        (true, rest)
    } else {
        (false, menu_id.strip_prefix(TRAY_MENU_INBOX_PREFIX)?)
    };
    let (raw_token, slug) = rest.split_once('.')?;
    let token = u64::from_str_radix(raw_token, 16).ok()?;
    let action = PendingTrayAction::from_slug(slug)?;
    Some(if is_contact {
        TrayActionKind::ContactRequest { token, action }
    } else {
        TrayActionKind::InboxEntry { token, action }
    })
}

/// Everything the tray lists above the window items: agent requests, contact requests, Inbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrayPendingModel {
    pub agents: Vec<TrayAgentEntry>,
    /// Contact requests (empty while locked; see `locked_contact_requests`).
    pub contacts: Vec<TrayPendingEntry>,
    /// Inbox entries (empty while locked; see `locked_inbox`).
    pub inbox: Vec<TrayPendingEntry>,
    /// Counts shown while the vault is locked (names are never kept).
    pub locked_contact_requests: usize,
    pub locked_inbox: usize,
}

impl TrayPendingModel {
    /// Combined pending count shown beside the icon.
    #[must_use]
    pub fn total(&self) -> usize {
        self.agents.len()
            + self.contacts.len().max(self.locked_contact_requests)
            + self.inbox.len().max(self.locked_inbox)
    }

    /// Names-free copy for a locked vault: kind-only agent entries and counts only.
    #[must_use]
    pub fn locked_view(&self) -> Self {
        Self {
            agents: self
                .agents
                .iter()
                .map(|e| TrayAgentEntry {
                    id: e.id,
                    label: e.locked_label.to_owned(),
                    locked_label: e.locked_label,
                    choices: &[],
                })
                .collect(),
            contacts: Vec::new(),
            inbox: Vec::new(),
            locked_contact_requests: self.contacts.len().max(self.locked_contact_requests),
            locked_inbox: self.inbox.len().max(self.locked_inbox),
        }
    }
}

/// Build the tray model from `state` (names only while unlocked; counts only while locked).
#[must_use]
pub fn tray_pending_model(state: &AppState) -> TrayPendingModel {
    let unlocked = state.unlocked();
    TrayPendingModel {
        agents: tray_agent_entries(&state.desktop.agent_requests, unlocked.is_some()),
        contacts: unlocked
            .map(|u| tray_pending::contact_request_entries(&u.contacts))
            .unwrap_or_default(),
        inbox: unlocked
            .map(|u| tray_pending::inbox_entries(&u.contacts))
            .unwrap_or_default(),
        locked_contact_requests: if unlocked.is_some() {
            0
        } else {
            state.desktop.locked_pending_counts.0
        },
        locked_inbox: if unlocked.is_some() {
            0
        } else {
            state.desktop.locked_pending_counts.1
        },
    }
}

/// Menu-ready view of one pending agent request. Labels hold names only (seat, secret or item)
/// while unlocked and only the request kind while locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayAgentEntry {
    pub id: Uuid,
    pub label: String,
    /// Kind-only label used whenever the vault is locked.
    pub locked_label: &'static str,
    /// Answers offered in the submenu; empty while the vault is locked ("Unlock to answer").
    pub choices: &'static [AgentRequestChoice],
}

/// Build the tray entries for `queue` (names hidden while `vault_unlocked` is false).
#[must_use]
pub fn tray_agent_entries(queue: &AgentRequestQueue, vault_unlocked: bool) -> Vec<TrayAgentEntry> {
    queue
        .iter()
        .map(|req| {
            if vault_unlocked {
                TrayAgentEntry {
                    id: req.id,
                    label: req.summary(),
                    locked_label: req.locked_label(),
                    choices: req.choices(),
                }
            } else {
                TrayAgentEntry {
                    id: req.id,
                    label: req.locked_label().to_owned(),
                    locked_label: req.locked_label(),
                    choices: &[],
                }
            }
        })
        .collect()
}

/// Text beside the menu bar icon for `pending` requests: the count on macOS (icon-only when
/// zero); the SNI `Title` on Linux. Windows has no title and shows the count in the tooltip.
#[must_use]
pub fn tray_title_for_count(pending: usize) -> String {
    if cfg!(target_os = "macos") {
        if pending == 0 {
            String::new()
        } else {
            pending.to_string()
        }
    } else if pending == 0 {
        TRAY_TITLE.to_owned()
    } else {
        format!("{TRAY_TITLE} ({pending})")
    }
}

/// Tray tooltip for `pending` items (agent requests, contact requests and Inbox combined).
#[must_use]
pub fn tray_tooltip_for_count(pending: usize) -> String {
    match pending {
        0 => TRAY_TITLE.to_owned(),
        n => format!("{TRAY_TITLE}: {n} pending"),
    }
}

fn push_pending_section(
    items: &mut Vec<TrayItem>,
    header_id: &str,
    title: &str,
    prefix: &str,
    entries: &[TrayPendingEntry],
    locked_count: usize,
) {
    let count = entries.len().max(locked_count);
    if count == 0 {
        return;
    }
    items.push(TrayItem::Action {
        id: header_id.to_owned(),
        label: format!("{title} ({count})"),
        enabled: false,
    });
    if entries.is_empty() {
        items.push(TrayItem::action(
            TRAY_MENU_UNLOCK_REVIEW,
            "Unlock to review",
        ));
    } else {
        for entry in entries {
            items.push(TrayItem::submenu(
                entry.label.clone(),
                entry
                    .actions
                    .iter()
                    .map(|a| TrayItem::action(pending_menu_id(prefix, entry.token, *a), a.label())),
            ));
        }
    }
    items.push(TrayItem::Separator);
}

/// Decision produced by the pure tray show/hide visibility state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayWindowAction {
    /// Restore, un-hide, un-minimize, focus, and bring the main window to the front.
    Show,
    /// Hide the main window while keeping the process resident in the menu bar / tray.
    Hide,
}

/// Pure show/hide toggle decision from real window visibility and minimized state.
///
/// Hides only when the window is currently visible and not minimized; otherwise shows/restores it.
#[must_use]
pub const fn decide_tray_toggle(window_visible: bool, window_minimized: bool) -> TrayWindowAction {
    if window_visible && !window_minimized {
        TrayWindowAction::Hide
    } else {
        TrayWindowAction::Show
    }
}

/// Canonical menu item label matching the real window state (`"Hide Arxiph"` only when visible
/// and not minimized; `"Show Arxiph"` whenever hidden, minimized, or closed).
#[must_use]
pub const fn tray_toggle_label(window_visible: bool, window_minimized: bool) -> &'static str {
    match decide_tray_toggle(window_visible, window_minimized) {
        TrayWindowAction::Hide => "Hide Arxiph",
        TrayWindowAction::Show => "Show Arxiph",
    }
}

/// Build Arxiph's monochrome template tray icon from the canonical P2 Diamond Ring mark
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

/// Build the native tray menu items: pending agent requests, contact requests and Inbox entries
/// (in that order), then window visibility, Quick Access, Lock and Quit. A locked vault shows
/// counts only (the model must come from [`TrayPendingModel::locked_view`] or a locked state).
#[must_use]
pub fn build_tray_menu(
    vault_unlocked: bool,
    window_visible: bool,
    window_minimized: bool,
    quick_access_accel: &str,
    lock_accel: &str,
    pending: &TrayPendingModel,
) -> Vec<TrayItem> {
    let locked_view;
    let pending = if vault_unlocked {
        pending
    } else {
        locked_view = pending.locked_view();
        &locked_view
    };
    let agent_requests = &pending.agents;
    let mut quick_item =
        TrayItem::action(TRAY_MENU_QUICK_ACCESS, "Quick Access").enabled(vault_unlocked);
    if let Ok(sc) = parse_accelerator(quick_access_accel) {
        quick_item = quick_item.key_equivalent(sc);
    }

    let mut lock_item = TrayItem::action(TRAY_MENU_LOCK, "Lock Vault").enabled(vault_unlocked);
    if let Ok(sc) = parse_accelerator(lock_accel) {
        lock_item = lock_item.key_equivalent(sc);
    }

    let toggle_label = tray_toggle_label(window_visible, window_minimized);

    let mut items = Vec::with_capacity(
        agent_requests.len() + pending.contacts.len() + pending.inbox.len() + 12,
    );
    if !agent_requests.is_empty() {
        items.push(TrayItem::Action {
            id: TRAY_MENU_AGENT_HEADER.to_owned(),
            label: format!("Agent requests ({})", agent_requests.len()),
            enabled: false,
        });
        for entry in agent_requests {
            let sub: Vec<TrayItem> = if vault_unlocked && !entry.choices.is_empty() {
                entry
                    .choices
                    .iter()
                    .map(|c| TrayItem::action(agent_menu_id(entry.id, c.slug()), c.label()))
                    .collect()
            } else {
                vec![TrayItem::action(
                    agent_menu_id(entry.id, TRAY_MENU_AGENT_UNLOCK),
                    "Unlock to answer",
                )]
            };
            items.push(TrayItem::submenu(entry.label.clone(), sub));
        }
        items.push(TrayItem::Separator);
    }
    push_pending_section(
        &mut items,
        TRAY_MENU_CONTACTS_HEADER,
        "Contact requests",
        TRAY_MENU_CONTACT_PREFIX,
        &pending.contacts,
        pending.locked_contact_requests,
    );
    push_pending_section(
        &mut items,
        TRAY_MENU_INBOX_HEADER,
        "Inbox",
        TRAY_MENU_INBOX_PREFIX,
        &pending.inbox,
        pending.locked_inbox,
    );
    items.extend([
        TrayItem::action(TRAY_MENU_SHOW, toggle_label),
        quick_item,
        lock_item,
        TrayItem::Separator,
        TrayItem::action(TRAY_MENU_QUIT, "Quit Arxiph"),
    ]);
    items
}

/// Pure mapper translating a [`rune::TrayEvent`] into a Arxiph [`DesktopEvent`].
#[must_use]
pub fn map_tray_event(event: &TrayEvent) -> Option<DesktopEvent> {
    match event {
        TrayEvent::Activate { .. } => Some(DesktopEvent::TrayAction(TrayActionKind::ToggleWindow)),
        TrayEvent::Menu(id) => match id.as_str() {
            TRAY_MENU_SHOW => Some(DesktopEvent::TrayAction(TrayActionKind::ToggleWindow)),
            TRAY_MENU_QUICK_ACCESS => {
                Some(DesktopEvent::TrayAction(TrayActionKind::OpenQuickAccess))
            }
            TRAY_MENU_LOCK => Some(DesktopEvent::TrayAction(TrayActionKind::LockVault)),
            TRAY_MENU_QUIT => Some(DesktopEvent::TrayAction(TrayActionKind::Quit)),
            TRAY_MENU_UNLOCK_REVIEW => Some(DesktopEvent::TrayAction(TrayActionKind::ShowWindow)),
            other => parse_agent_menu_id(other)
                .or_else(|| parse_pending_menu_id(other))
                .map(DesktopEvent::TrayAction),
        },
        TrayEvent::HostChanged(shown) => Some(DesktopEvent::TrayHostChanged { shown: *shown }),
        _ => None,
    }
}

/// Observe real window visibility from the registered [`AppHandle`] when available, falling back
/// to the state tracked in `state.desktop` during headless tests.
pub fn refresh_window_visibility_from_os(state: &mut AppState) {
    let live = ACTIVE_APP_HANDLE.with(|slot| {
        slot.borrow().as_ref().map(|handle| {
            let visible = handle.is_visible();
            let minimized = handle.is_minimized().unwrap_or(false);
            (visible, minimized)
        })
    });
    if let Some((visible, minimized)) = live {
        state.desktop.window_visible = visible;
        state.desktop.window_minimized = minimized;
    }
}

/// Show, un-hide (including macOS `Cmd+H`), un-minimize, recreate if closed, and focus the main
/// Arxiph window, updating tray menu state to `"Hide Arxiph"`.
pub fn show_main_window(state: &mut AppState, tx: &mut Tx) {
    tracing::info!("tray: showing main Arxiph window");
    ACTIVE_APP_HANDLE.with(|slot| {
        if let Some(handle) = slot.borrow().as_ref() {
            handle.unhide_app();
            handle.open();
        }
    });
    tx.unhide_app();
    tx.focus_window("main");
    state.desktop.window_visible = true;
    state.desktop.window_minimized = false;
    sync_active_tray_menu_for_state(state);
}

/// Hide the main Arxiph window while keeping the process resident in the tray, updating the tray
/// menu label to `"Show Arxiph"`.
pub fn hide_main_window(state: &mut AppState, _tx: &mut Tx) {
    tracing::info!("tray: hiding main Arxiph window");
    ACTIVE_APP_HANDLE.with(|slot| {
        if let Some(handle) = slot.borrow().as_ref() {
            handle.hide();
        }
    });
    state.desktop.window_visible = false;
    state.desktop.window_minimized = false;
    sync_active_tray_menu_for_state(state);
}

/// Toggle the main window between shown and hidden based on its real OS visibility state.
pub fn toggle_main_window(state: &mut AppState, tx: &mut Tx) {
    refresh_window_visibility_from_os(state);
    match decide_tray_toggle(state.desktop.window_visible, state.desktop.window_minimized) {
        TrayWindowAction::Hide => hide_main_window(state, tx),
        TrayWindowAction::Show => show_main_window(state, tx),
    }
}

/// Window close-request handler (`App::on_close_request`).
///
/// When a system tray host is visibly hosting our icon and `keep_running_in_tray` is enabled,
/// closing the main window hides it into the menu bar / tray (`CloseResponse::Defer` +
/// `AppHandle::hide()`) so reopening via the tray or Dock restores it instantaneously and the
/// menu item switches to `"Show Arxiph"`. When no tray host is shown (e.g., GNOME without
/// AppIndicator) or keep-in-tray is disabled, closing the window locks the vault and quits cleanly.
pub fn handle_close_request(state: &mut AppState, tx: &mut Tx) -> CloseResponse {
    if state.desktop.should_keep_running_in_tray() {
        hide_main_window(state, tx);
        CloseResponse::Defer
    } else {
        if state.session.is_unlocked() {
            state.lock(tx);
        }
        tx.quit();
        CloseResponse::Close
    }
}

/// Window closed notification (`App::on_close`) keeping tray menu state accurate if the window
/// was closed directly by the OS.
pub fn handle_window_closed(state: &mut AppState, _tx: &mut Tx) {
    state.desktop.window_visible = false;
    state.desktop.window_minimized = false;
    sync_active_tray_menu_for_state(state);
}

/// Window focus transition hook (`App::on_focus`) keeping tray Show/Hide label aligned with
/// OS-initiated hide (`Cmd+H`), minimize, and activation transitions, and driving desktop
/// Auto Unlock and security-key PIN focus.
pub fn handle_window_focus(state: &mut AppState, focused: bool, tx: &mut Tx) {
    if focused {
        state.desktop.window_visible = true;
        state.desktop.window_minimized = false;
        state.on_foreground();
    } else {
        refresh_window_visibility_from_os(state);
    }
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    crate::desktop::auto_unlock::handle_window_focus(state, focused, tx);
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    let _ = tx;
    sync_active_tray_menu_for_state(state);
}

/// macOS Dock click / Finder reopen hook (`App::on_reopen`): always brings the main window back.
pub fn handle_app_reopen(state: &mut AppState, _has_visible_windows: bool, tx: &mut Tx) -> bool {
    show_main_window(state, tx);
    true
}

/// Live OS system tray handle keeping Arxiph's tray icon and menu active.
pub struct DesktopTrayHandle {
    tray: Tray,
    /// Pending count last shown beside the icon (avoids redundant title / tooltip updates).
    shown_count: Cell<usize>,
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
        window_visible: bool,
        quick_access_accel: &str,
        lock_accel: &str,
    ) -> Result<Self, TrayError> {
        let items = build_tray_menu(
            vault_unlocked,
            window_visible,
            false,
            quick_access_accel,
            lock_accel,
            &TrayPendingModel::default(),
        );
        let spec = TraySpec::new(TRAY_APP_ID, TRAY_TITLE, build_tray_icon())
            .tooltip(tray_tooltip_for_count(0))
            .menu(items);

        let tray = Tray::new(spec, move |event| {
            if let Some(desktop_ev) = map_tray_event(&event) {
                inbox.push(WorkerEvent::Desktop(desktop_ev));
                ACTIVE_APP_HANDLE.with(|slot| {
                    if let Some(handle) = slot.borrow().as_ref() {
                        handle.wake();
                    }
                });
            }
        })?;

        Ok(Self {
            tray,
            shown_count: Cell::new(0),
        })
    }

    /// Returns whether a tray host is currently displaying the icon (`Some(true)` on macOS,
    /// probed asynchronously via `org.kde.StatusNotifierWatcher` on Linux).
    #[must_use]
    pub fn host_shown(&self) -> Option<bool> {
        self.tray.host_shown()
    }

    /// Refresh the tray context menu, pending count title and tooltip.
    pub fn sync_menu(
        &self,
        vault_unlocked: bool,
        window_visible: bool,
        window_minimized: bool,
        quick_access_accel: &str,
        lock_accel: &str,
        pending: &TrayPendingModel,
    ) {
        self.tray.set_menu(build_tray_menu(
            vault_unlocked,
            window_visible,
            window_minimized,
            quick_access_accel,
            lock_accel,
            pending,
        ));
        let count = pending.total();
        if self.shown_count.replace(count) != count {
            self.tray.set_title(tray_title_for_count(count));
            self.tray.set_tooltip(tray_tooltip_for_count(count));
        }
    }
}

thread_local! {
    /// Main-thread owner for the live OS system tray handle so `main.rs` never drops the tray
    /// and lock/unlock, window visibility, or shortcut updates can invoke `sync_menu` live.
    static ACTIVE_TRAY: RefCell<Option<DesktopTrayHandle>> = const { RefCell::new(None) };

    /// Main-thread `AppHandle<AppState>` captured before `App::run()` so tray Show/Hide/Quit
    /// actions can reliably un-hide (`Cmd+H`), un-minimize, recreate, hide, and wake the app.
    static ACTIVE_APP_HANDLE: RefCell<Option<AppHandle<AppState>>> = const { RefCell::new(None) };

    /// Pending model last built from `AppState`, reused by callers that sync the menu without
    /// state access (lock-state and shortcut changes).
    static PENDING_MODEL: RefCell<TrayPendingModel> = RefCell::new(TrayPendingModel::default());
}

/// Pending model currently shown by the live tray menu.
#[must_use]
pub fn active_tray_pending_model() -> TrayPendingModel {
    PENDING_MODEL.with(|m| m.borrow().clone())
}

/// Register the live [`DesktopTrayHandle`] on the UI thread for the lifetime of the app.
pub fn install_active_tray(handle: DesktopTrayHandle) {
    ACTIVE_TRAY.with(|slot| {
        *slot.borrow_mut() = Some(handle);
    });
}

/// Register the primary [`AppHandle<AppState>`] on the UI thread so tray actions control real
/// window visibility (`open`, `hide`, `unhide_app`, `is_visible`, `is_minimized`).
pub fn install_app_handle(handle: AppHandle<AppState>) {
    ACTIVE_APP_HANDLE.with(|slot| {
        *slot.borrow_mut() = Some(handle);
    });
}

/// Synchronize the live tray context menu from [`AppState`] (vault lock state, real window
/// visibility, and configured shortcuts).
pub fn sync_active_tray_menu_for_state(state: &AppState) {
    let model = tray_pending_model(state);
    PENDING_MODEL.with(|m| *m.borrow_mut() = model);
    sync_active_tray_menu_with_visibility(
        state.session.is_unlocked(),
        state.desktop.window_visible,
        state.desktop.window_minimized,
        &state.desktop.shortcuts.quick_access_accelerator,
        &state.desktop.shortcuts.lock_accelerator,
    );
}

/// Synchronize the live tray context menu with explicit visibility flags.
pub fn sync_active_tray_menu_with_visibility(
    vault_unlocked: bool,
    window_visible: bool,
    window_minimized: bool,
    quick_access_accel: &str,
    lock_accel: &str,
) {
    ACTIVE_TRAY.with(|slot| {
        if let Some(handle) = slot.borrow().as_ref() {
            PENDING_MODEL.with(|model| {
                handle.sync_menu(
                    vault_unlocked,
                    window_visible,
                    window_minimized,
                    quick_access_accel,
                    lock_accel,
                    &model.borrow(),
                );
            });
        }
    });
}

/// Backwards-compatible helper synchronizing the live tray context menu when visibility is
/// unchanged (reads live visibility from `ACTIVE_APP_HANDLE` when available).
pub fn sync_active_tray_menu(vault_unlocked: bool, quick_access_accel: &str, lock_accel: &str) {
    let (visible, minimized) = ACTIVE_APP_HANDLE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|h| (h.is_visible(), h.is_minimized().unwrap_or(false)))
            .unwrap_or((true, false))
    });
    sync_active_tray_menu_with_visibility(
        vault_unlocked,
        visible,
        minimized,
        quick_access_accel,
        lock_accel,
    );
}

/// Drop any active tray or app handle registered on the current thread (for clean shutdown/tests).
pub fn clear_active_tray() {
    ACTIVE_TRAY.with(|slot| {
        *slot.borrow_mut() = None;
    });
    ACTIVE_APP_HANDLE.with(|slot| {
        *slot.borrow_mut() = None;
    });
    PENDING_MODEL.with(|m| *m.borrow_mut() = TrayPendingModel::default());
}

/// Rasterize Arxiph's monochrome P2 Diamond Ring (`MARK_XS_MONO`) into a `px x px`
/// straight-RGBA template bitmap (white RGB + anti-aliased coverage alpha, `px * px * 4` bytes).
fn rasterize_brand_mark_rgba(px: u32) -> Vec<u8> {
    let coverage = rune::text::icon_coverage(&arxiph_theme::brand::MARK_XS_MONO, px);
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

    #[test]
    fn tray_visibility_state_machine_matches_real_window_state() {
        // Visible & not minimized -> label says "Hide Arxiph", toggle hides.
        assert_eq!(decide_tray_toggle(true, false), TrayWindowAction::Hide);
        assert_eq!(tray_toggle_label(true, false), "Hide Arxiph");

        // Hidden -> label says "Show Arxiph", toggle shows.
        assert_eq!(decide_tray_toggle(false, false), TrayWindowAction::Show);
        assert_eq!(tray_toggle_label(false, false), "Show Arxiph");

        // Visible but minimized -> label says "Show Arxiph", toggle restores & focuses.
        assert_eq!(decide_tray_toggle(true, true), TrayWindowAction::Show);
        assert_eq!(tray_toggle_label(true, true), "Show Arxiph");

        // Closed / hidden & minimized -> label says "Show Arxiph".
        assert_eq!(decide_tray_toggle(false, true), TrayWindowAction::Show);
        assert_eq!(tray_toggle_label(false, true), "Show Arxiph");
    }

    #[test]
    fn tray_menu_label_reflects_visibility_and_activate_toggles() {
        let shown_menu = build_tray_menu(
            true,
            true,
            false,
            "CmdOrCtrl+Shift+Space",
            "CmdOrCtrl+Shift+L",
            &TrayPendingModel::default(),
        );
        let first_shown = format!("{:?}", shown_menu[0]);
        assert!(
            first_shown.contains("Hide Arxiph"),
            "visible window must show Hide Arxiph, got: {first_shown}"
        );

        let hidden_menu = build_tray_menu(
            true,
            false,
            false,
            "CmdOrCtrl+Shift+Space",
            "CmdOrCtrl+Shift+L",
            &TrayPendingModel::default(),
        );
        let first_hidden = format!("{:?}", hidden_menu[0]);
        assert!(
            first_hidden.contains("Show Arxiph"),
            "hidden window must show Show Arxiph, got: {first_hidden}"
        );

        assert!(matches!(
            map_tray_event(&TrayEvent::Menu(TRAY_MENU_SHOW.to_owned())),
            Some(DesktopEvent::TrayAction(TrayActionKind::ToggleWindow))
        ));
        assert!(matches!(
            map_tray_event(&TrayEvent::Menu(TRAY_MENU_QUIT.to_owned())),
            Some(DesktopEvent::TrayAction(TrayActionKind::Quit))
        ));
    }
}
