// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests covering first-launch setup, multi-line secret layout, plain-mono keys,
//! SSH key default naming & focus, scroll-safe disabled controls, debug capture-protection
//! defaults, and discarding unsaved new-item drafts on Cancel.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::time::{Duration, Instant};

use cipharx_app::desktop_state::{
    CaptureProtectionSupport, DesktopSecurityState, default_exclude_from_capture,
};
use cipharx_app::responsive_state::{LayoutClass, PHONE_VIEWPORT_SIZE};
use cipharx_app::settings_store::PersistedAppSettings;
use cipharx_app::state::{NavSection, SettingsSection, VaultSession, demo_vault_state};
use cipharx_app::worker::{
    VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox, vault_requires_first_run_setup,
};
use cipharx_app::{AppState, DEFAULT_WINDOW_SIZE, PrivateBaseClientConfig, build_app};
use cipharx_core::ItemType;
use cipharx_core::ids::{ItemId, VaultId};
use cipharx_core::item::{
    ItemContent, ItemMetadata, ItemPayload, SecureNoteItem, SshKeyItem, VaultItem,
};
use cipharx_crypto::secret::secret_string;
use cipharx_platform::unlock::KeystoreSelection;
use cipharx_store::{CipharxVault, ItemFilter, VaultProfile};
use rune::{ElementInfo, Env, Key, KeyEvent, Mods, PaintCommand, Runtime, SnapshotFrame};
use tempfile::TempDir;

fn dark_env() -> Env {
    Env::new(true, 1.0)
}

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..6 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

fn find_el(rt: &Runtime<AppState>, key: &str) -> Option<ElementInfo> {
    let suffix = format!("/{key}");
    rt.elements().into_iter().find(|el| {
        !el.exiting
            && (el.key.as_deref() == Some(key) || el.path == key || el.path.ends_with(&suffix))
    })
}

fn find_el_under(
    rt: &Runtime<AppState>,
    ancestor_key: &str,
    child_key: &str,
) -> Option<ElementInfo> {
    let encoded = ancestor_key.replace('/', "%2F");
    rt.elements().into_iter().find(|el| {
        !el.exiting
            && el.key.as_deref() == Some(child_key)
            && (el.path.contains(ancestor_key) || el.path.contains(&encoded))
    })
}
fn rect_overlaps(a: [f32; 4], b: [f32; 4]) -> bool {
    let a_right = a[0] + a[2];
    let a_bottom = a[1] + a[3];
    let b_right = b[0] + b[2];
    let b_bottom = b[1] + b[3];
    a[0] < b_right - 0.5 && a_right > b[0] + 0.5 && a[1] < b_bottom - 0.5 && a_bottom > b[1] + 0.5
}

fn drain_inbox(inbox: &WorkerInbox) -> Vec<WorkerEvent> {
    let mut out = Vec::new();
    let _ = inbox.drain_into(&mut out);
    out
}

fn wait_for_worker_event(
    inbox: &WorkerInbox,
    timeout: Duration,
    mut pred: impl FnMut(&WorkerEvent) -> bool,
) -> Option<WorkerEvent> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for ev in drain_inbox(inbox) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    None
}

fn color_key(c: [f32; 4]) -> [u16; 4] {
    [
        (c[0] * 1000.0).round() as u16,
        (c[1] * 1000.0).round() as u16,
        (c[2] * 1000.0).round() as u16,
        (c[3] * 1000.0).round() as u16,
    ]
}

fn text_run_colors_for_key(frame: &SnapshotFrame, key: &str) -> HashSet<[u16; 4]> {
    let suffix = format!("/{key}");
    let mut colors = HashSet::new();
    for cmd in &frame.snapshot.commands {
        if let PaintCommand::Text(run) = cmd {
            let key_matches = run
                .key
                .as_deref()
                .is_some_and(|k| k == key || k.ends_with(&suffix));
            if key_matches && !run.display[run.bytes.clone()].trim().is_empty() {
                colors.insert(color_key([
                    run.color.r,
                    run.color.g,
                    run.color.b,
                    run.color.a,
                ]));
            }
        }
    }
    colors
}

#[test]
fn first_launch_always_shows_choose_and_confirm_master_password() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("personal.db");

    // 1. Fresh data dir: Frame-1 probe must immediately report first-run setup.
    assert!(
        vault_requires_first_run_setup(&db_path),
        "non-existent vault must require first-run setup"
    );

    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker");

    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_path.clone(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: PrivateBaseClientConfig::default(),
    }));

    let mut opened_first_run = None;
    let mut saw_unexpected_unlock = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        for ev in drain_inbox(&inbox) {
            match ev {
                WorkerEvent::VaultOpened {
                    is_locked,
                    is_first_run,
                    ..
                } => {
                    opened_first_run = Some((is_locked, is_first_run));
                }
                WorkerEvent::Unlocked(_) => {
                    saw_unexpected_unlock = true;
                }
                _ => {}
            }
        }
        if opened_first_run.is_some() {
            // Wait briefly to confirm no auto-unlock event follows.
            std::thread::sleep(Duration::from_millis(120));
            for ev in drain_inbox(&inbox) {
                if matches!(ev, WorkerEvent::Unlocked(_)) {
                    saw_unexpected_unlock = true;
                }
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    assert_eq!(
        opened_first_run,
        Some((true, true)),
        "first launch must stay locked in first-run setup mode"
    );
    assert!(
        !saw_unexpected_unlock,
        "first launch must never auto-unlock without a master password"
    );

    // 2. Verify UI renders BOTH choose + confirm password inputs on first launch.
    let mut state = AppState::default();
    if let Some(locked) = state.locked_mut() {
        locked.is_first_run = true;
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);
    assert!(
        find_el(&rt, "lock/password").is_some(),
        "first-run lock screen must render primary master password input"
    );
    assert!(
        find_el(&rt, "lock/confirm-password").is_some(),
        "first-run lock screen must render confirm master password input"
    );

    // 3. Re-opening a vault whose DB file exists on disk without any configured master password
    //    (e.g. app closed before finishing setup) MUST still require first-run setup.
    assert!(db_path.exists());
    assert!(
        vault_requires_first_run_setup(&db_path),
        "passwordless vault without .privatebase-lock envelope must still require setup"
    );
    let _ = worker.send(WorkerCommand::Shutdown);
    std::thread::sleep(Duration::from_millis(50));

    let inbox2 = WorkerInbox::new();
    let worker2 = VaultWorkerHandle::spawn_with_keystore(inbox2.clone(), KeystoreSelection::Memory)
        .expect("spawn second hermetic worker");
    assert!(worker2.send(WorkerCommand::OpenVault {
        path: db_path.clone(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: PrivateBaseClientConfig::default(),
    }));
    let opened2 = wait_for_worker_event(&inbox2, Duration::from_secs(10), |ev| {
        matches!(ev, WorkerEvent::VaultOpened { .. })
    })
    .expect("second open must emit VaultOpened");
    match opened2 {
        WorkerEvent::VaultOpened {
            is_locked,
            is_first_run,
            ..
        } => {
            assert!(is_locked, "passwordless existing vault must stay locked");
            assert!(
                is_first_run,
                "passwordless existing vault must still show first-run setup"
            );
        }
        _ => unreachable!(),
    }

    // 4. Completing first-run setup configures the master password and unlocks; subsequent opens
    //    report is_first_run == false.
    assert!(worker2.send(WorkerCommand::UnlockPassword {
        password: secret_string("First-Launch-Master!2026".to_owned()),
        configure_if_unset: true,
    }));
    let unlocked_ev = wait_for_worker_event(&inbox2, Duration::from_secs(15), |ev| {
        matches!(ev, WorkerEvent::Unlocked(_))
    });
    assert!(
        unlocked_ev.is_some(),
        "completing first-run setup must configure master password and unlock"
    );
    assert!(
        !vault_requires_first_run_setup(&db_path),
        "configured vault with .privatebase-lock envelope must no longer trigger first-run setup"
    );
    let _ = worker2.send(WorkerCommand::Shutdown);
}

#[test]
fn multiline_secret_fields_avoid_overlap_and_use_plain_mono_for_keys() {
    let mut unlocked = demo_vault_state("Personal Vault".to_owned());
    let vault_id = unlocked.items.first().map_or_else(
        || VaultId::new_v7(1_760_000_000_000, [1; 10]),
        |e| e.metadata.vault_id,
    );

    // Ensure we have an SSH key with a multi-line PEM block containing digits and symbols.
    let pem_block = concat!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n",
        "QyNTUxOQAAACB4x9A2kL8+P3/qR7vN1mW5tY0uC6hJ2fE4dS8gK1pQ9wAAAJhZ1x2c3v4b\n",
        "-----END OPENSSH PRIVATE KEY-----"
    );
    let ssh_id = ItemId::new_v7(1_760_000_000_999, [9; 10]);
    let ssh_item = VaultItem::new(
        ItemMetadata::new(
            ssh_id,
            vault_id,
            ItemType::SshKey,
            "SSH key · ed25519 · 2026-12-30",
            1_760_000_000_999,
        ),
        ItemPayload::new(ItemContent::SshKey(SshKeyItem {
            private_key: secret_string(pem_block.to_owned()),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHjH0DaQvz4/96R7vN1mW5tY0uC6hJ2fE4dS8gK1pQ9w deploy@prod".to_owned(),
            fingerprint: "SHA256:9xA2kL8P3qR7vN1mW5tY0uC6hJ2fE4dS8gK1pQ9w".to_owned(),
            passphrase: None,
            comment: Some("deploy@prod".to_owned()),
            ..SshKeyItem::default()
        })),
    )
    .expect("valid ssh item");

    unlocked.selected_id = Some(ssh_id);
    unlocked.selected_item = Some(ssh_item.clone());
    unlocked.item_cache.insert(ssh_id, ssh_item);
    unlocked.revealed_fields.insert("private-key".to_owned());

    let mut state = AppState::default();
    state.session = VaultSession::Unlocked(Box::new(unlocked));

    // Desktop layout check: Hide & Copy buttons must NOT overlap the multi-line private key text,
    // and the private key text must use a single plain mono color (no password digit/symbol colors).
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);

    let key_text = find_el(&rt, "detail/field/private-key/text").expect("private-key text element");
    let reveal_btn =
        find_el(&rt, "detail/field/private-key/reveal-btn").expect("private-key Hide button");
    let copy_btn =
        find_el(&rt, "detail/field/private-key/copy-btn").expect("private-key Copy button");

    assert!(
        !rect_overlaps(key_text.rect, reveal_btn.rect),
        "Hide button {:?} must not overlap private key text {:?}",
        reveal_btn.rect,
        key_text.rect
    );
    assert!(
        !rect_overlaps(key_text.rect, copy_btn.rect),
        "Copy button {:?} must not overlap private key text {:?}",
        copy_btn.rect,
        key_text.rect
    );
    assert!(
        reveal_btn.rect[1] + reveal_btn.rect[3] <= key_text.rect[1] + 2.0,
        "Hide button {:?} should sit in header row above private key text {:?}",
        reveal_btn.rect,
        key_text.rect
    );

    let frame = rt.frame_snapshot(1.0 / 60.0);
    let key_colors = text_run_colors_for_key(&frame, "detail/field/private-key/text");
    assert_eq!(
        key_colors.len(),
        1,
        "SSH private key PEM must use uniform plain mono color without password digit/symbol coloring, got {key_colors:?}"
    );

    // Multi-line SecureNote check on desktop: buttons must sit above and never overlap body text.
    let note_id = ItemId::new_v7(1_760_000_001_000, [8; 10]);
    let note_item = VaultItem::new(
        ItemMetadata::new(
            note_id,
            vault_id,
            ItemType::SecureNote,
            "Recovery Codes",
            1_760_000_001_000,
        ),
        ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
            body: secret_string("1111-AAAA-2222\n3333-BBBB-4444\n5555-CCCC-6666".to_owned()),
            ..SecureNoteItem::default()
        })),
    )
    .expect("valid note item");
    if let Some(u) = rt.state.unlocked_mut() {
        u.selected_id = Some(note_id);
        u.selected_item = Some(note_item.clone());
        u.item_cache.insert(note_id, note_item);
        u.revealed_fields.clear();
        u.revealed_fields.insert("note-body".to_owned());
    }
    settle(&mut rt);

    let note_text = find_el(&rt, "detail/field/note-body/text").expect("note-body text element");
    let note_reveal =
        find_el(&rt, "detail/field/note-body/reveal-btn").expect("note-body Hide button");
    let note_copy = find_el(&rt, "detail/field/note-body/copy-btn").expect("note-body Copy button");
    assert!(!rect_overlaps(note_text.rect, note_reveal.rect));
    assert!(!rect_overlaps(note_text.rect, note_copy.rect));

    // Contrast check: a Login password with letters + digits + symbols MUST still have multi-color
    // password syntax highlighting.
    let mut pw_state = AppState::default();
    let mut pw_unlocked = demo_vault_state("Personal Vault".to_owned());
    pw_unlocked.revealed_fields.insert("password".to_owned());
    pw_state.session = VaultSession::Unlocked(Box::new(pw_unlocked));
    let mut pw_rt = build_app(pw_state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut pw_rt);
    let _pw_el =
        find_el(&pw_rt, "detail/field/password/text").expect("revealed login password element");
    let pw_frame = pw_rt.frame_snapshot(1.0 / 60.0);
    let pw_colors = text_run_colors_for_key(&pw_frame, "detail/field/password/text");
    assert!(
        pw_colors.len() >= 2,
        "Login password must preserve digit/symbol syntax coloring, got {pw_colors:?}"
    );

    // Phone layout check for multi-line SSH private key: Hide & Copy sit in header, zero overlap.
    let mut phone_state = AppState::default();
    let mut phone_unlocked = demo_vault_state("Personal Vault".to_owned());
    let ssh_item_phone = rt.state.unlocked().unwrap().item_cache[&ssh_id].clone();
    phone_unlocked.selected_id = Some(ssh_id);
    phone_unlocked.selected_item = Some(ssh_item_phone);
    phone_unlocked
        .revealed_fields
        .insert("private-key".to_owned());
    phone_state.session = VaultSession::Unlocked(Box::new(phone_unlocked));
    phone_state.responsive.forced_class = Some(LayoutClass::Compact);
    phone_state.responsive.open_detail();

    let mut phone_rt = build_app(phone_state).headless_runtime(PHONE_VIEWPORT_SIZE, dark_env());
    settle(&mut phone_rt);
    let phone_key = find_el_under(&phone_rt, "detail/field/private-key", "value")
        .expect("phone private-key value");
    let phone_reveal = find_el_under(&phone_rt, "detail/field/private-key", "reveal-btn")
        .expect("phone private-key reveal-btn");
    let phone_copy = find_el_under(&phone_rt, "detail/field/private-key", "copy-btn")
        .expect("phone private-key copy-btn");
    assert!(!rect_overlaps(phone_key.rect, phone_reveal.rect));
    assert!(!rect_overlaps(phone_key.rect, phone_copy.rect));
}

#[test]
fn ssh_key_default_name_focus_and_cancel_discards_unsaved_draft() {
    let mut state = AppState::default();
    let unlocked = demo_vault_state("Personal Vault".to_owned());
    let initial_count = unlocked.items.len();
    let initial_selected = unlocked.selected_id;
    state.session = VaultSession::Unlocked(Box::new(unlocked));

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);

    // Trigger New Item picker -> SSH Key (via UI button click).
    rt.click("workspace/new-item-btn");
    settle(&mut rt);
    rt.click("workspace/new-kind/SshKey");
    settle(&mut rt);

    // F5: Meaningful default SSH key title (never "Untitled SSH Key") and title focused on create.
    {
        let u = rt.state.unlocked().expect("unlocked");
        assert!(u.detail_draft.editing);
        assert!(u.detail_draft.is_new_unsaved);
        let title = u.detail_draft.title_edit.text.as_str();
        assert!(
            title.starts_with("SSH key · ed25519 · "),
            "expected meaningful SSH key default name, got '{title}'"
        );
        assert_ne!(title, "Untitled SSH Key");
        // F8: Vault item count must NOT have increased before Save.
        assert_eq!(
            u.items.len(),
            initial_count,
            "new unsaved draft must not appear in vault items list before Save"
        );
    }
    let focused_paths: Vec<String> = rt
        .elements()
        .into_iter()
        .filter(|el| el.focused)
        .map(|el| el.path)
        .collect();
    assert!(
        rt.state.unlocked().unwrap().detail_draft.title_edit.focused,
        "creating a new item must focus detail/edit-title; focused={focused_paths:?}"
    );

    // Generate an ECDSA P-256 keypair inside the unsaved draft; verify default title updates.
    rt.click("detail/edit-ssh-gen-p256");
    settle(&mut rt);
    {
        let u = rt.state.unlocked().expect("unlocked");
        assert!(
            u.detail_draft
                .title_edit
                .text
                .starts_with("SSH key · ecdsa-p256 · "),
            "generating ECDSA P-256 should update default title, got '{}'",
            u.detail_draft.title_edit.text
        );
        assert!(!u.detail_draft.ssh_private_key_edit.text.is_empty());
        assert_eq!(u.items.len(), initial_count);
    }

    // F8: Press Cancel on the never-saved generated SSH key -> completely discarded.
    rt.click("detail/cancel-edit-btn");
    settle(&mut rt);
    {
        let u = rt.state.unlocked().expect("unlocked");
        assert!(!u.detail_draft.editing);
        assert!(!u.detail_draft.is_new_unsaved);
        assert_eq!(
            u.items.len(),
            initial_count,
            "cancelling a never-saved new item must keep vault item count unchanged"
        );
        assert_eq!(
            u.selected_id, initial_selected,
            "cancelling a never-saved new item must restore previous selection"
        );
        assert!(
            u.detail_draft.ssh_private_key_edit.text.is_empty(),
            "discarded draft private key buffer must be zeroized"
        );
    }

    // Also verify Escape cancels a new draft cleanly.
    rt.click("workspace/new-item-btn");
    settle(&mut rt);
    rt.click("workspace/new-kind/Login");
    settle(&mut rt);
    assert!(rt.state.unlocked().unwrap().detail_draft.is_new_unsaved);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    settle(&mut rt);
    assert_eq!(rt.state.unlocked().unwrap().items.len(), initial_count);
    assert!(!rt.state.unlocked().unwrap().detail_draft.editing);

    // Verify editing an existing item + Cancel drops edits while keeping the item intact.
    rt.click("detail/edit-btn");
    settle(&mut rt);
    let orig_title = rt
        .state
        .unlocked()
        .unwrap()
        .selected_item
        .as_ref()
        .unwrap()
        .metadata
        .title
        .clone();
    rt.state
        .unlocked_mut()
        .unwrap()
        .detail_draft
        .title_edit
        .replace_text("Mutated Unsaved Title".to_owned());
    rt.click("detail/cancel-edit-btn");
    settle(&mut rt);
    {
        let u = rt.state.unlocked().unwrap();
        assert!(!u.detail_draft.editing);
        assert_eq!(u.items.len(), initial_count);
        assert_eq!(u.selected_item.as_ref().unwrap().metadata.title, orig_title);
    }

    // Verify creating + pressing Save actually adds 1 item to the vault.
    rt.click("workspace/new-item-btn");
    settle(&mut rt);
    rt.click("workspace/new-kind/SshKey");
    settle(&mut rt);
    rt.click("detail/edit-ssh-gen-ed25519");
    settle(&mut rt);
    rt.click("detail/save-btn");
    settle(&mut rt);
    {
        let u = rt.state.unlocked().unwrap();
        assert!(!u.detail_draft.editing);
        assert!(!u.detail_draft.is_new_unsaved);
        assert_eq!(
            u.items.len(),
            initial_count + 1,
            "saving a new item must add it to the vault"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_new_item_writes_nothing_to_sqlite_trash_or_audit() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("draft-cancel.db");

    // Seed an empty password-protected vault in a temp dir with InMemory keystore.
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker");

    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_path.clone(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: PrivateBaseClientConfig::default(),
    }));
    assert!(
        wait_for_worker_event(&inbox, Duration::from_secs(10), |ev| matches!(
            ev,
            WorkerEvent::VaultOpened { .. }
        ))
        .is_some()
    );
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string("Cancel-Draft-Test!2026".to_owned()),
        configure_if_unset: true,
    }));
    let snap = wait_for_worker_event(&inbox, Duration::from_secs(15), |ev| {
        matches!(ev, WorkerEvent::Unlocked(_))
    })
    .expect("vault unlocked");
    let WorkerEvent::Unlocked(snapshot) = snap else {
        unreachable!();
    };

    let mut state = AppState::default();
    // Avoid flaking on build/CI hosts where OS HID idle time exceeds 5 minutes.
    state.desktop.security.auto_lock_enabled = false;
    state.attach_worker(worker);
    state.session = VaultSession::Unlocked(Box::new(
        cipharx_app::state::ZeroizingVaultState::from_snapshot(*snapshot),
    ));

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);
    assert_eq!(rt.state.unlocked().unwrap().items.len(), 0);

    // Create SSH key draft, generate keypair, then press Cancel.
    rt.click("workspace/new-item-btn");
    settle(&mut rt);
    rt.click("workspace/new-kind/SshKey");
    settle(&mut rt);
    rt.click("detail/edit-ssh-gen-ed25519");
    settle(&mut rt);
    rt.click("detail/cancel-edit-btn");
    settle(&mut rt);
    assert_eq!(rt.state.unlocked().unwrap().items.len(), 0);

    // Request a fresh VaultRefreshed from the live SQLite worker to prove 0 rows were persisted.
    if let Some(w) = &rt.state.worker {
        let _ = w.send(WorkerCommand::RefreshVault);
    }
    let refreshed = wait_for_worker_event(&inbox, Duration::from_secs(5), |ev| {
        matches!(ev, WorkerEvent::VaultRefreshed(_))
    })
    .expect("expected VaultRefreshed from live worker");
    match refreshed {
        WorkerEvent::VaultRefreshed(s) => {
            assert_eq!(
                s.items.len(),
                0,
                "SQLite vault must contain 0 items after cancelling an unsaved draft"
            );
            assert_eq!(
                s.activity_events.len(),
                0,
                "SQLite activity log must contain 0 entries after cancelling an unsaved draft"
            );
        }
        _ => unreachable!(),
    }

    if let Some(w) = &rt.state.worker {
        let _ = w.send(WorkerCommand::Shutdown);
    }
    let _ = (CipharxVault::schema_tables(), ItemFilter::default());
}

#[test]
fn scrollable_disabled_controls_emit_no_offscreen_opacity_layers() {
    let mut state = AppState::default();
    let mut unlocked = demo_vault_state("Personal Vault".to_owned());
    unlocked.nav = NavSection::Settings;
    state.desktop.security.auto_lock_enabled = false;
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.set_settings_section(SettingsSection::Security);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);

    for key in [
        "recovery-center/qr-confirm-btn",
        "recovery-center/qr-reject-btn",
        "settings/idle-preset/300",
    ] {
        let el = find_el(&rt, key).unwrap_or_else(|| panic!("expected mounted element '{key}'"));
        assert!(
            (el.layer_opacity - 1.0).abs() < 1e-4,
            "disabled button '{key}' inside scroller must have layer_opacity == 1.0 (got {})",
            el.layer_opacity
        );
    }

    // Check Watchtower disabled HIBP scan button too.
    rt.state.select_nav(NavSection::Watchtower);
    settle(&mut rt);
    let hibp_btn =
        find_el(&rt, "watchtower/hibp-scan-btn").expect("expected watchtower/hibp-scan-btn");
    assert!(
        (hibp_btn.layer_opacity - 1.0).abs() < 1e-4,
        "watchtower/hibp-scan-btn must have layer_opacity == 1.0 (got {})",
        hibp_btn.layer_opacity
    );
}

#[test]
fn screen_capture_protection_defaults_off_in_debug_builds_and_toggles_cleanly() {
    assert_eq!(
        default_exclude_from_capture(CaptureProtectionSupport::Supported),
        !cfg!(debug_assertions),
        "screen-capture protection must default off in debug builds and on in release builds"
    );
    assert!(!default_exclude_from_capture(
        CaptureProtectionSupport::UnsupportedLinux
    ));

    let sec = DesktopSecurityState::default();
    let persisted = PersistedAppSettings::default();
    if CaptureProtectionSupport::current_platform() == CaptureProtectionSupport::Supported {
        assert_eq!(sec.exclude_from_capture, !cfg!(debug_assertions));
        assert_eq!(persisted.exclude_from_capture, !cfg!(debug_assertions));
    } else {
        assert!(!sec.exclude_from_capture);
        assert!(!persisted.exclude_from_capture);
    }

    // Verify Settings -> Security switch toggles exclude_from_capture on supported platforms.
    let mut state = AppState::default();
    let mut unlocked = demo_vault_state("Personal Vault".to_owned());
    unlocked.nav = NavSection::Settings;
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.set_settings_section(SettingsSection::Security);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);
    if CaptureProtectionSupport::current_platform() == CaptureProtectionSupport::Supported {
        let before = rt.state.desktop.security.exclude_from_capture;
        rt.update(|_, tx| {
            tx.scroll_into_view("settings/capture-switch");
        });
        settle(&mut rt);
        rt.click("settings/capture-switch");
        settle(&mut rt);
        assert_eq!(
            rt.state.desktop.security.exclude_from_capture, !before,
            "Settings -> Security screen-capture toggle must still work"
        );
    }
}
