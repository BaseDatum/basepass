// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owner bugs after joining an iPad from an iPhone QR:
//! - the joined device offered "Create your master password" before its first sync had
//!   delivered the account password (it must wait, then ask to **enter** the existing one);
//! - right after the join the vault list showed half-received rows (it must show a first-sync
//!   screen until a peer finished sending, with a timeout "Continue Anyway" path);
//! - a still-syncing item surfaced as an error toast.
//!
//! Pure UI state machine driven through the worker inbox: no vault, keychain, or network.

#![forbid(unsafe_code)]

use arxiph_app::onboarding_state::{JoinPasswordMode, OnboardingStep};
use arxiph_app::state::FirstSyncUi;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_store::FirstSyncProgress;
use rune::{Env, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

fn stub_worker(state: &mut AppState) -> (WorkerInbox, UnboundedReceiver<WorkerCommand>) {
    let inbox = WorkerInbox::new();
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(tx, inbox.clone()));
    (inbox, rx)
}

/// Advance the runtime's own clock by `secs` (frames drive `AppState::poll`, so the first-sync
/// timeout sees the same clock the app does).
fn advance(rt: &mut Runtime<AppState>, secs: f64) {
    rt.frame(secs);
    rt.frame(1.0 / 60.0);
}

fn shown(rt: &Runtime<AppState>, key: &str) -> bool {
    rt.elements()
        .into_iter()
        .any(|el| !el.exiting && el.key.as_deref() == Some(key))
}

fn text_of(rt: &Runtime<AppState>, key: &str) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .and_then(|el| el.text)
}

fn progress(items: u64, shared: bool, caught_up: bool) -> FirstSyncProgress {
    FirstSyncProgress {
        items_ready: items,
        known_peers: 1,
        any_peer_connected: true,
        caught_up,
        account_password_shared: shared,
        ..FirstSyncProgress::default()
    }
}

fn mode(rt: &Runtime<AppState>) -> JoinPasswordMode {
    rt.state
        .onboarding()
        .map(|o| o.join_password_mode)
        .expect("onboarding")
}

fn joined_runtime() -> (
    Runtime<AppState>,
    WorkerInbox,
    UnboundedReceiver<WorkerCommand>,
) {
    let mut state = AppState::default();
    let (inbox, rx) = stub_worker(&mut state);
    state.enter_onboarding_fresh();
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    inbox.push(WorkerEvent::InviteScanJoined);
    advance(&mut rt, 0.5);
    (rt, inbox, rx)
}

#[test]
fn joined_device_waits_for_first_sync_then_enters_the_account_password() {
    let (mut rt, inbox, _rx) = joined_runtime();
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::MasterPassword)
    );
    assert_eq!(mode(&rt), JoinPasswordMode::WaitingForSync);
    assert!(shown(&rt, "onboarding/first-sync-title"));
    assert!(
        !shown(&rt, "onboarding/create-vault-btn"),
        "never offers Create before first sync answered"
    );

    inbox.push(WorkerEvent::FirstSyncProgress(progress(40, false, false)));
    advance(&mut rt, 0.5);
    assert_eq!(mode(&rt), JoinPasswordMode::WaitingForSync);
    assert_eq!(
        text_of(&rt, "onboarding/first-sync-count").as_deref(),
        Some("40 items received")
    );

    inbox.push(WorkerEvent::FirstSyncProgress(progress(212, true, false)));
    advance(&mut rt, 0.5);
    assert_eq!(mode(&rt), JoinPasswordMode::EnterExisting);
    assert_eq!(
        text_of(&rt, "onboarding/password-title").as_deref(),
        Some("Enter your master password")
    );
    assert!(
        !shown(&rt, "onboarding/confirm-password-field"),
        "entering the existing password needs no confirmation"
    );
}

#[test]
fn timeout_offers_an_explicit_create_path_and_the_account_password_still_wins() {
    let (mut rt, inbox, _rx) = joined_runtime();
    inbox.push(WorkerEvent::FirstSyncProgress(progress(0, false, false)));
    advance(&mut rt, 0.5);
    assert!(!shown(&rt, "onboarding/first-sync-create-anyway"));
    advance(&mut rt, 61.0);
    assert_eq!(mode(&rt), JoinPasswordMode::WaitingTimedOut);
    assert!(shown(&rt, "onboarding/first-sync-create-anyway"));

    rt.click("onboarding/first-sync-create-anyway");
    advance(&mut rt, 0.5);
    assert_eq!(mode(&rt), JoinPasswordMode::CreateNew);
    assert!(shown(&rt, "onboarding/create-vault-btn"));

    // The account's password arrives late: it replaces the Create form.
    inbox.push(WorkerEvent::FirstSyncProgress(progress(5, true, false)));
    advance(&mut rt, 0.5);
    assert_eq!(mode(&rt), JoinPasswordMode::EnterExisting);
}

#[test]
fn first_sync_without_any_account_password_offers_create() {
    let (mut rt, inbox, _rx) = joined_runtime();
    inbox.push(WorkerEvent::FirstSyncProgress(progress(212, false, true)));
    advance(&mut rt, 0.5);
    assert_eq!(mode(&rt), JoinPasswordMode::CreateNew);
    assert!(shown(&rt, "onboarding/confirm-password-field"));
}

#[test]
fn unlocked_joined_vault_shows_first_sync_until_a_peer_finished() {
    let mut state = AppState::default();
    arxiph_app::state::scene_workspace_dark(&mut state);
    // The runtime clock jumps by whole seconds here: keep idle auto-lock out of the way.
    state.desktop.security.auto_lock_enabled = false;
    let (inbox, _rx) = stub_worker(&mut state);
    let mut rt = build_app(state).headless_runtime((390.0, 844.0), Env::new(true, 1.0));
    advance(&mut rt, 0.5);
    rt.update(|s, _tx| {
        s.first_sync = Some(FirstSyncUi {
            progress: progress(120, true, false),
            started_at: s.clock,
            dismissed: false,
            timeout_reached: false,
        });
    });
    advance(&mut rt, 0.5);
    assert!(shown(&rt, "first-sync/card"), "no half-received list");
    assert!(!shown(&rt, "first-sync/continue-btn"));

    advance(&mut rt, 61.0);
    assert!(shown(&rt, "first-sync/continue-btn"), "timeout path");

    inbox.push(WorkerEvent::FirstSyncProgress(progress(212, true, true)));
    advance(&mut rt, 61.0);
    assert!(!shown(&rt, "first-sync/card"), "list appears on its own");
}

#[test]
fn an_item_still_syncing_is_not_an_error() {
    let mut state = AppState::default();
    arxiph_app::state::scene_workspace_dark(&mut state);
    // The runtime clock jumps by whole seconds here: keep idle auto-lock out of the way.
    state.desktop.security.auto_lock_enabled = false;
    let (inbox, _rx) = stub_worker(&mut state);
    let first = state
        .unlocked()
        .and_then(|u| u.items.first().map(|e| e.metadata.id))
        .expect("demo item");
    if let Some(u) = state.unlocked_mut() {
        u.selected_id = Some(first);
        u.selected_item = None;
        u.toast_message = None;
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    inbox.push(WorkerEvent::ItemPendingSync { item_id: first });
    advance(&mut rt, 0.5);
    let u = rt.state.unlocked().expect("unlocked");
    assert!(u.toast_message.is_none(), "no error toast");
    assert_eq!(u.selected_pending_sync, Some(first));
}
