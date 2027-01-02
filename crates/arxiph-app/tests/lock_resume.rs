// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Locking and unlocking puts the user back where they were: the same section or folder, the
//! open item, the phone's detail pane, and an unsaved edit with its typed values. A revealed
//! password comes back masked. An item or folder deleted meanwhile falls back quietly.
//!
//! Every lock path is driven through the UI state: the lock button / shortcut (`AppState::lock`),
//! desktop idle auto-lock, and the worker reporting a lock (iOS / Android backgrounding,
//! suspend, worker auto-lock, screen lock, sleep). Every unlock method (master password, PIN,
//! Face ID / Touch ID, security key, passkey) ends in the same `WorkerEvent::Unlocked`, which a
//! stub worker delivers here. No vault, keychain, or network.

#![forbid(unsafe_code)]

use std::time::Duration;

use arxiph_app::desktop::security::poll_auto_lock_and_clipboard_with_idle;
use arxiph_app::responsive_state::{MobilePane, PHONE_VIEWPORT_SIZE};
use arxiph_app::state::{NavSection, VaultSession, ZeroizingVaultState, demo_vault_state};
use arxiph_app::worker::{
    UnlockedVaultSnapshot, VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_core::ids::ItemId;
use rune::{Env, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const EDITED_TITLE: &str = "Edited before the lock";

#[derive(Debug, Clone, Copy)]
enum LockPath {
    /// Lock button, shortcut, tray, or the iOS host's immediate lock.
    Manual,
    /// Desktop idle auto-lock.
    IdleAutoLock,
    /// The worker locked the vault (backgrounding, suspend, screen lock, sleep, its own timer).
    Worker,
}

const LOCK_PATHS: [LockPath; 3] = [LockPath::Manual, LockPath::IdleAutoLock, LockPath::Worker];

struct Harness {
    rt: Runtime<AppState>,
    inbox: WorkerInbox,
    rx: UnboundedReceiver<WorkerCommand>,
}

fn harness(size: (f32, f32)) -> Harness {
    let mut state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
    state.desktop.security.auto_lock_enabled = true;
    state.desktop.security.auto_lock_idle_secs = 60;
    let inbox = WorkerInbox::new();
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(tx, inbox.clone()));
    let mut rt = build_app(state)
        .headless_runtime(size, Env::new(true, 2.0))
        .strict_keys(true);
    rt.frame(0.0);
    Harness { rt, inbox, rx }
}

impl Harness {
    fn settle(&mut self) {
        for _ in 0..6 {
            self.rt.frame(1.0 / 60.0);
        }
    }

    fn unlocked(&self) -> &ZeroizingVaultState {
        self.rt.state.unlocked().expect("unlocked")
    }

    fn lock(&mut self, path: LockPath) {
        match path {
            LockPath::Manual => self.rt.update(|s, tx| s.lock(tx)),
            LockPath::IdleAutoLock => self.rt.update(|s, tx| {
                let now = s.clock + 10.0;
                poll_auto_lock_and_clipboard_with_idle(
                    s,
                    now - 10.0,
                    now,
                    Some(Duration::from_secs(3_600)),
                    tx,
                );
            }),
            LockPath::Worker => self.inbox.push(WorkerEvent::VaultLocked {
                reason: "Vault locked".to_owned(),
            }),
        }
        self.settle();
        assert!(
            matches!(self.rt.state.session, VaultSession::Locked(_)),
            "{path:?} locks"
        );
        while self.rx.try_recv().is_ok() {}
    }

    /// The worker's answer to any unlock method.
    fn unlock(&mut self, snapshot: UnlockedVaultSnapshot) -> Vec<WorkerCommand> {
        self.inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
        self.settle();
        assert!(self.rt.state.session.is_unlocked(), "unlocks");
        let mut sent = Vec::new();
        while let Ok(cmd) = self.rx.try_recv() {
            sent.push(cmd);
        }
        sent
    }
}

/// What the worker reports on unlock for `st` (the vault as stored).
fn snapshot_of(st: &ZeroizingVaultState) -> UnlockedVaultSnapshot {
    UnlockedVaultSnapshot {
        vault_name: st.vault_name.clone(),
        items: st.items.iter().map(|e| e.metadata.clone()).collect(),
        folders: st.folders.clone(),
        tags: st.tags.clone(),
        seats: Vec::new(),
        proposals: Vec::new(),
        agent_proposal_requests: Vec::new(),
        audit_entries: Vec::new(),
        activity_events: Vec::new(),
        watchtower_summary: None,
        quantum_exposure: Default::default(),
        security_level: Default::default(),
        sync_summary: None,
        device_names: Default::default(),
        now_unix_secs: 0,
    }
}

/// An item filed in the demo "Work" folder, and that folder.
fn work_folder_item(st: &ZeroizingVaultState) -> (NavSection, ItemId) {
    let folder = st.folders.iter().find(|f| f.name == "Work").expect("Work");
    let item = st
        .items
        .iter()
        .find(|e| e.metadata.folder_id == Some(folder.id))
        .expect("an item in Work");
    (NavSection::Folder(folder.id), item.metadata.id)
}

/// Open the Work folder, open an item, start editing it, type a title, and reveal the password.
fn navigate_and_edit(h: &mut Harness) -> (NavSection, ItemId) {
    let (nav, item_id) = work_folder_item(h.unlocked());
    let nav_c = nav.clone();
    h.rt.update(move |s, tx| {
        s.select_nav(nav_c);
        s.select_item(item_id, tx);
        s.toggle_reveal_field("password");
        s.responsive.mobile_pane = MobilePane::Detail;
        let u = s.unlocked_mut().expect("unlocked");
        u.detail_draft.editing = true;
        u.detail_draft
            .title_edit
            .replace_text(EDITED_TITLE.to_owned());
    });
    h.settle();
    let u = h.unlocked();
    assert_eq!(u.nav, nav);
    assert_eq!(u.selected_id, Some(item_id));
    assert!(!u.revealed_fields.is_empty());
    (nav, item_id)
}

#[test]
fn every_lock_path_returns_to_the_same_place_with_the_edit() {
    for path in LOCK_PATHS {
        let mut h = harness(DEFAULT_WINDOW_SIZE);
        let snapshot = snapshot_of(h.unlocked());
        let (nav, item_id) = navigate_and_edit(&mut h);
        h.lock(path);
        assert!(
            h.rt.state.resume.is_some(),
            "{path:?}: kept in memory while locked"
        );

        let sent = h.unlock(snapshot);
        let u = h.unlocked();
        assert_eq!(u.nav, nav, "{path:?}: same folder");
        assert_eq!(u.selected_id, Some(item_id), "{path:?}: same item");
        assert!(u.detail_draft.editing, "{path:?}: still editing");
        assert_eq!(u.detail_draft.item_id, Some(item_id));
        assert_eq!(
            u.detail_draft.title_edit.text, EDITED_TITLE,
            "{path:?}: typed title"
        );
        assert!(
            u.revealed_fields.is_empty(),
            "{path:?}: revealed fields come back masked"
        );
        assert!(
            sent.iter()
                .any(|c| matches!(c, WorkerCommand::LoadItem { item_id: id } if *id == item_id)),
            "{path:?}: the open item reloads"
        );
        assert!(h.rt.state.resume.is_none(), "{path:?}: used once");

        // The reloaded item does not overwrite the edit in progress.
        let item = h.unlocked().item_cache.get(&item_id).cloned();
        if let Some(item) = item {
            h.inbox.push(WorkerEvent::ItemLoaded(Box::new(item)));
            h.settle();
            assert_eq!(h.unlocked().detail_draft.title_edit.text, EDITED_TITLE);
        }
    }
}

#[test]
fn phone_comes_back_on_the_detail_pane() {
    let mut h = harness(PHONE_VIEWPORT_SIZE);
    let snapshot = snapshot_of(h.unlocked());
    let (_, item_id) = navigate_and_edit(&mut h);
    h.lock(LockPath::Worker);
    assert_eq!(
        h.rt.state.responsive.mobile_pane,
        MobilePane::List,
        "lock resets the pane"
    );
    h.unlock(snapshot);
    assert_eq!(h.rt.state.responsive.mobile_pane, MobilePane::Detail);
    assert_eq!(h.unlocked().selected_id, Some(item_id));
}

#[test]
fn unsaved_new_item_survives_the_lock() {
    let mut h = harness(DEFAULT_WINDOW_SIZE);
    let snapshot = snapshot_of(h.unlocked());
    let mut item = h
        .unlocked()
        .item_cache
        .values()
        .next()
        .cloned()
        .expect("a demo item");
    let new_id = ItemId::new_v7(1_900_000_000_000, [0x5e; 10]);
    item.metadata.id = new_id;
    h.rt.update(move |s, tx| {
        s.begin_new_item_draft(item, tx);
        let u = s.unlocked_mut().expect("unlocked");
        u.detail_draft
            .title_edit
            .replace_text(EDITED_TITLE.to_owned());
    });
    h.settle();
    h.lock(LockPath::Manual);

    let sent = h.unlock(snapshot);
    let u = h.unlocked();
    assert_eq!(u.selected_id, Some(new_id));
    assert!(u.detail_draft.editing && u.detail_draft.is_new_unsaved);
    assert_eq!(u.detail_draft.title_edit.text, EDITED_TITLE);
    assert!(
        u.selected_item
            .as_ref()
            .is_some_and(|i| i.metadata.id == new_id),
        "the draft item is back"
    );
    assert!(
        !sent
            .iter()
            .any(|c| matches!(c, WorkerCommand::LoadItem { .. })),
        "a never-saved item is not loaded from the vault"
    );
}

#[test]
fn deleted_item_falls_back_to_its_folder() {
    let mut h = harness(DEFAULT_WINDOW_SIZE);
    let (nav, item_id) = navigate_and_edit(&mut h);
    let mut snapshot = snapshot_of(h.unlocked());
    snapshot.items.retain(|m| m.id != item_id);
    h.lock(LockPath::Worker);

    h.unlock(snapshot);
    let u = h.unlocked();
    assert_eq!(u.nav, nav, "still in the folder");
    assert_ne!(u.selected_id, Some(item_id), "the deleted item is not open");
    assert!(!u.detail_draft.editing, "its edit is dropped");
    if let Some(selected) = u.selected_id {
        assert!(u.items.iter().any(|e| e.metadata.id == selected));
    }
    assert!(u.toast_message.is_none(), "no error shown");
}

#[test]
fn deleted_folder_falls_back_to_all_items() {
    let mut h = harness(DEFAULT_WINDOW_SIZE);
    let (nav, item_id) = navigate_and_edit(&mut h);
    let NavSection::Folder(folder_id) = nav else {
        unreachable!()
    };
    let mut snapshot = snapshot_of(h.unlocked());
    snapshot.folders.retain(|f| f.id != folder_id);
    h.lock(LockPath::Manual);

    h.unlock(snapshot);
    let u = h.unlocked();
    assert_eq!(u.nav, NavSection::All);
    assert_eq!(u.selected_id, Some(item_id), "the item itself still exists");
}

#[test]
fn another_vault_does_not_inherit_the_place() {
    let mut h = harness(DEFAULT_WINDOW_SIZE);
    let (nav, _) = navigate_and_edit(&mut h);
    let mut snapshot = snapshot_of(h.unlocked());
    snapshot.vault_name = "Work Vault".to_owned();
    h.lock(LockPath::Manual);

    h.unlock(snapshot);
    let u = h.unlocked();
    assert_ne!(u.nav, nav);
    assert!(!u.detail_draft.editing);
    assert_ne!(u.detail_draft.title_edit.text, EDITED_TITLE);
}
