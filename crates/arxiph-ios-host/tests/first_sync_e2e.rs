// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! First pairing + first sync from scratch, in both directions, through the real app layers:
//! the desktop vault worker and the iOS host (C-ABI configured) mobile worker and phone UI.
//!
//! 1. Desktop -> phone: a fresh desktop vault with a master password and a row in **every**
//!    synced table (enumerated from Private Base's synced-table registry, including its own
//!    link tables) invites a brand-new phone, which scans the animated QR through the iOS
//!    scan entry points.
//! 2. Phone -> desktop: the phone is the original device and shows the invite; a brand-new
//!    desktop joins from it (the owner's iPad-from-iPhone path).
//!
//! In both directions the new device must: wait for first sync and then ask to **enter** the
//! account master password (never offer Create while the account has one), unlock with it,
//! receive every row with nothing parked and no "needs attention" state, propagate its own
//! change back to the original, and reopen locked after a restart. A third device that joined
//! earlier and is now offline stays in the account's device list the whole time, so one stale
//! peer must not hold up the fresh device's first sync.
//!
//! Throwaway in-memory keystore and temp vaults only (each test runs in an isolated child
//! process with an empty environment); loopback networking only.

#![cfg(not(target_os = "ios"))]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arxiph_app::invite_scan_state::PhoneScanPhase;
use arxiph_app::onboarding_state::{
    JoinPasswordMode, OnboardingStage, OnboardingStep, decide_join_password_mode,
};
use arxiph_app::prepare_mobile_live_state;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::invite_qr::FountainEncoder;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{SecretString, secret_bytes, secret_string};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::invite_transfer::{BroadcastEvent, ScanPhase};
use arxiph_store::{
    ArxiphVault, PrivateBaseProjectConfig, SyncBadgeState, VaultProfile, VaultStore,
};
use common::{
    CHILD_MARKER, child_container, configure_ios_host, phone_runtime, poll_until, settle,
    submit_frame,
};
use privatebase::{Options, PrivateBase, QueryRowExt as _, QuickstartKeystore, SqlValue};

const PASSWORD: &str = "First-Sync-Account-Pass!2027";

/// A vault worker plus every event it reported.
struct Node {
    worker: VaultWorkerHandle,
    inbox: WorkerInbox,
    events: Vec<WorkerEvent>,
}

impl Node {
    fn spawn(profile: VaultProfile, path: &Path) -> Self {
        let inbox = WorkerInbox::new();
        let worker =
            VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
                .expect("worker");
        let mut node = Self {
            worker,
            inbox,
            events: Vec::new(),
        };
        node.worker.send(WorkerCommand::OpenVault {
            path: path.to_path_buf(),
            vault_name: "Personal Vault".to_owned(),
            profile,
            client_config: PrivateBaseProjectConfig::default(),
        });
        assert!(node.wait_for(Duration::from_secs(30), |e| matches!(
            e,
            WorkerEvent::VaultOpened { .. }
        )));
        node
    }

    fn pump(&mut self) {
        let mut evs = Vec::new();
        self.inbox.drain_into(&mut evs);
        self.events.extend(evs);
    }

    fn wait_for(&mut self, timeout: Duration, mut pred: impl FnMut(&WorkerEvent) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.pump();
            if self.events.iter().any(&mut pred) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn vault(&self) -> Arc<ArxiphVault> {
        self.worker.open_vault_handle().expect("open vault")
    }

    fn create_password_and_unlock(&mut self) {
        self.worker.send(WorkerCommand::UnlockPassword {
            password: secret_string(PASSWORD.to_owned()),
            configure_if_unset: true,
        });
        assert!(
            self.wait_for(Duration::from_secs(60), |e| matches!(
                e,
                WorkerEvent::Unlocked(_)
            )),
            "unlock failed: {:?}",
            self.events
        );
    }

    fn create_invite(&mut self) -> Arc<FountainEncoder> {
        self.worker.send(WorkerCommand::CreateDeviceInvite);
        assert!(
            self.wait_for(Duration::from_secs(30), |e| matches!(
                e,
                WorkerEvent::InviteBroadcastReady { .. }
            )),
            "invite broadcast did not start: {:?}",
            self.events
        );
        self.events
            .iter()
            .find_map(|e| match e {
                WorkerEvent::InviteBroadcastReady { encoder } => Some(encoder.clone()),
                _ => None,
            })
            .expect("encoder")
    }

    fn sas(&self) -> Option<[String; 4]> {
        self.events.iter().find_map(|e| match e {
            WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::SasReady { words }) => {
                Some(words.clone())
            }
            _ => None,
        })
    }

    fn shutdown(self) {
        self.worker.send(WorkerCommand::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.worker.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio")
        .block_on(f)
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms")
}

/// Application tables synced by Private Base on `vault` (its own `_privatebase*` bookkeeping
/// tables excluded), straight from the synced-table registry.
fn synced_app_tables(vault: &ArxiphVault) -> Vec<(String, Vec<String>)> {
    vault
        .privatebase()
        .list_synced_tables()
        .expect("synced tables")
        .into_iter()
        .filter(|t| !t.table_name.starts_with('_'))
        .map(|t| (t.table_name, t.pk_columns))
        .collect()
}

fn declared_type(vault: &ArxiphVault, table: &str, column: &str) -> String {
    vault
        .privatebase()
        .query(
            "SELECT type FROM pragma_table_info(?1) WHERE name = ?2",
            (table, column),
        )
        .expect("table info")
        .rows
        .first()
        .and_then(|r| r.as_str(0).map(str::to_ascii_uppercase))
        .unwrap_or_default()
}

fn count_rows(vault: &ArxiphVault, table: &str) -> i64 {
    vault
        .privatebase()
        .query(&format!("SELECT COUNT(*) FROM \"{table}\""), ())
        .ok()
        .and_then(|r| r.rows.first().and_then(|row| row.as_i64(0)))
        .unwrap_or(-1)
}

/// Primary keys of every row of `table`, hex-encoded per column.
fn primary_keys(vault: &ArxiphVault, table: &str, pk: &[String]) -> BTreeSet<String> {
    let cols = pk
        .iter()
        .map(|c| format!("hex(\"{c}\")"))
        .collect::<Vec<_>>()
        .join(" || '|' || ");
    let Ok(res) = vault
        .privatebase()
        .query(&format!("SELECT {cols} FROM \"{table}\""), ())
    else {
        return BTreeSet::new();
    };
    res.rows
        .iter()
        .filter_map(|r| r.as_str(0).map(str::to_owned))
        .collect()
}

/// A real, fully encrypted login item (vault_items plus its URIs and custom fields).
fn put_login(vault: &ArxiphVault, title: &str, seed: u8) -> ItemId {
    let t0 = now_ms();
    let id = ItemId::new_v7(t0, [seed; 10]);
    let mut payload = ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
        username: Some(format!("{title}@example.com")),
        password: Some(SecretString::from("first-sync-item-secret")),
        uris: vec![arxiph_core::item::LoginUri::new(
            "https://first-sync.example.com/login",
            None,
        )],
        totp: None,
        passkeys: Vec::new(),
        password_history: Vec::new(),
    })));
    payload.custom_fields = vec![arxiph_core::item::CustomField::text("Region", "eu")];
    let mut meta = ItemMetadata::new(id, vault.vault_id(), ItemType::Login, title, t0);
    meta.tags = vec!["first-sync".to_owned()];
    block_on(vault.put_item(&VaultItem::new(meta, payload).expect("item"), t0)).expect("put item");
    id
}

/// Give every synced application table at least one row: a real item for the item tables,
/// then a generic row (unique primary key, column defaults) for every table still empty.
/// Returns the expected primary keys per table.
fn seed_every_table(vault: &ArxiphVault) -> BTreeMap<String, BTreeSet<String>> {
    put_login(vault, "Seeded Login", 0x11);
    let pb = vault.privatebase();
    for (table, pk) in synced_app_tables(vault) {
        if count_rows(vault, &table) > 0 {
            continue;
        }
        let values: Vec<SqlValue> = pk
            .iter()
            .enumerate()
            .map(|(i, col)| {
                let ty = declared_type(vault, &table, col);
                if ty.contains("BLOB") {
                    let mut b = format!("{table}/{col}").into_bytes();
                    b.push(u8::try_from(i).unwrap_or(0));
                    SqlValue::Blob(b)
                } else {
                    // Arxiph and Private Base text keys are UUIDs.
                    let salt = u8::try_from(table.len() * 7 + col.len() + i).unwrap_or(0);
                    SqlValue::Text(ItemId::new_v7(now_ms(), [salt; 10]).to_string())
                }
            })
            .collect();
        let cols = pk
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let marks = (1..=pk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        pb.execute(
            &format!("INSERT INTO \"{table}\" ({cols}) VALUES ({marks})"),
            values,
        )
        .unwrap_or_else(|err| panic!("seed row in {table}: {err}"));
    }
    let mut expected = BTreeMap::new();
    for (table, pk) in synced_app_tables(vault) {
        let keys = primary_keys(vault, &table, &pk);
        assert!(
            !keys.is_empty(),
            "{table} has no row on the original device"
        );
        expected.insert(table, keys);
    }
    expected
}

/// Tables whose seeded rows have not (all) arrived on `vault` yet.
fn missing_tables(
    vault: &ArxiphVault,
    expected: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let pks: BTreeMap<String, Vec<String>> = synced_app_tables(vault).into_iter().collect();
    expected
        .iter()
        .filter(|(table, keys)| {
            let Some(pk) = pks.get(*table) else {
                return true;
            };
            !keys.is_subset(&primary_keys(vault, table, pk))
        })
        .map(|(t, _)| t.clone())
        .collect()
}

fn parked_changes(vault: &ArxiphVault) -> i64 {
    vault
        .privatebase()
        .status()
        .map(|s| i64::try_from(s.parked_change_count).unwrap_or(i64::MAX))
        .unwrap_or(-1)
}

/// Join a third device to the account and take it offline again: a stale peer that stays in
/// the device list.
fn add_stale_peer(original: &ArxiphVault, dir: &Path) {
    let invite = original
        .privatebase()
        .invite()
        .expect("invite for stale peer");
    let stale = block_on(PrivateBase::join_with(
        dir.join("stale.db"),
        invite,
        Options::new()
            .keystore(QuickstartKeystore::InMemoryTest)
            .key_slot("first-sync-stale-peer")
            .listen_addr("127.0.0.1:0".parse().expect("addr"))
            .lan_discovery(false),
    ))
    .expect("stale peer joins");
    let deadline = Instant::now() + Duration::from_secs(30);
    while original.privatebase().status().map_or(0, |s| s.peers.len()) == 0
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(stale);
    eprintln!("stale third peer joined and went offline");
}

/// Assert the fresh device finished first sync cleanly: every seeded row, nothing parked,
/// no attention state.
fn assert_clean_first_sync(
    fresh: &ArxiphVault,
    expected: &BTreeMap<String, BTreeSet<String>>,
    label: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut missing = missing_tables(fresh, expected);
    while (!missing.is_empty() || parked_changes(fresh) != 0) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        missing = missing_tables(fresh, expected);
    }
    assert!(
        missing.is_empty(),
        "[{label}] rows never arrived in: {missing:?}"
    );
    assert_eq!(parked_changes(fresh), 0, "[{label}] changes left parked");
    let summary = fresh.sync_summary().expect("sync summary");
    assert!(
        summary.blocking_conditions.is_empty() && summary.badge != SyncBadgeState::Attention,
        "[{label}] sync needs attention: {summary:?}"
    );
    assert!(!summary.finishing_first_sync, "[{label}] {summary:?}");
    eprintln!(
        "[{label}] first sync complete: {} tables, 0 parked, badge {:?}",
        expected.len(),
        summary.badge
    );
}

/// A change made on `from` reaches `to`.
fn assert_change_propagates(from: &ArxiphVault, to: &ArxiphVault, label: &str) {
    let id = put_login(from, "Made On The New Device", 0x77);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(item) = block_on(to.get_item(id)) {
            assert_eq!(item.metadata.title, "Made On The New Device");
            eprintln!("[{label}] change from the new device reached the original");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "[{label}] change never propagated back"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The joined device's password step must never have offered Create while the account has a
/// password: replay the first-sync samples it received through the UI decision.
fn assert_never_offered_create(events: &[WorkerEvent], label: &str) {
    let mut shared_seen = false;
    for e in events {
        match e {
            WorkerEvent::FirstSyncProgress(p) => {
                if p.account_password_shared {
                    shared_seen = true;
                }
                if !shared_seen {
                    assert_ne!(
                        decide_join_password_mode(Some(p), 0.0, false),
                        JoinPasswordMode::CreateNew,
                        "[{label}] would have offered Create before the account password arrived: {p:?}"
                    );
                }
            }
            WorkerEvent::AccountPasswordStatus { shared: true } => shared_seen = true,
            _ => {}
        }
    }
    assert!(
        shared_seen,
        "[{label}] the account password never reached the joined device"
    );
}

// ---------------------------------------------------------------------------------------------
// 1. Desktop -> phone
// ---------------------------------------------------------------------------------------------

fn run_desktop_to_phone() {
    let container = child_container();
    let desk_dir = container.join("Desktop");
    std::fs::create_dir_all(&desk_dir).expect("desktop dir");
    let mut desk = Node::spawn(VaultProfile::Desktop, &desk_dir.join("personal.db"));
    desk.create_password_and_unlock();
    let expected = seed_every_table(&desk.vault());
    eprintln!("seeded tables: {:?}", expected.keys().collect::<Vec<_>>());
    add_stale_peer(&desk.vault(), &desk_dir);
    let encoder = desk.create_invite();
    let k = u32::try_from(encoder.fragment_count()).expect("k");

    // Brand-new phone, configured through the iOS C ABI, scans the animated invite.
    let db = configure_ios_host(&container, Some(noop_scanner), None);
    let mut rt = phone_runtime(prepare_mobile_live_state(db.clone()));
    assert!(poll_until(&mut rt, Duration::from_secs(20), |s| {
        s.onboarding()
            .is_some_and(|o| o.step == OnboardingStep::Welcome)
    }));
    rt.click("onboarding/welcome-continue-btn");
    settle(&mut rt);
    rt.click("onboarding/choose-join-btn");
    settle(&mut rt);
    rt.click("onboarding/join-scan-btn");
    settle(&mut rt);
    for seq in 1..k * 6 {
        submit_frame(&encoder.frame(seq), seq % 4 == 0);
        std::thread::sleep(Duration::from_millis(8));
        rt.update(|s, tx| {
            let now = s.clock + 0.1;
            let _ = s.poll(now, tx);
        });
        if rt
            .state
            .onboarding()
            .is_some_and(|o| matches!(o.scan.phase, PhoneScanPhase::AwaitingConfirmation(_)))
        {
            break;
        }
    }
    assert!(
        poll_until(&mut rt, Duration::from_secs(30), |s| s
            .onboarding()
            .is_some_and(|o| {
                matches!(o.scan.phase, PhoneScanPhase::AwaitingConfirmation(_))
            })),
        "phone never verified the invite"
    );
    assert!(desk.wait_for(Duration::from_secs(20), |e| matches!(
        e,
        WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::SasReady { .. })
    )));
    let phone_words = match rt.state.onboarding().map(|o| o.scan.phase.clone()) {
        Some(PhoneScanPhase::AwaitingConfirmation(w)) => w,
        other => panic!("unexpected phase {other:?}"),
    };
    assert_eq!(
        Some(phone_words),
        desk.sas(),
        "same 4 words on both screens"
    );
    desk.worker
        .send(WorkerCommand::ConfirmInviteScan { approve: true });

    // The joined phone waits for first sync, then asks to ENTER the account password.
    let mut modes = Vec::new();
    assert!(
        poll_until(&mut rt, Duration::from_secs(90), |s| {
            if let Some(o) = s.onboarding().filter(|o| o.password_required_only) {
                if modes.last() != Some(&o.join_password_mode) {
                    modes.push(o.join_password_mode);
                }
                o.join_password_mode == JoinPasswordMode::EnterExisting
                    && o.step == OnboardingStep::MasterPassword
            } else {
                false
            }
        }),
        "phone never asked for the account password; modes {modes:?}; first_sync={:?}; phone_peers={:?}; desk_addr={:?}",
        rt.state.first_sync,
        rt.state
            .worker
            .as_ref()
            .and_then(|w| w.open_vault_handle())
            .map(|v| v.privatebase().status().map(|st| st
                .peers
                .iter()
                .map(|p| (p.state, p.pending_inbound_records, p.last_error.clone()))
                .collect::<Vec<_>>())),
        desk.vault().privatebase().local_peer_addr()
    );
    assert!(
        !modes.contains(&JoinPasswordMode::CreateNew),
        "phone offered Create while the account has a password: {modes:?}"
    );
    eprintln!("phone password step modes: {modes:?}");
    if let Some(ob) = rt.state.onboarding_mut() {
        ob.password_edit.replace_text(PASSWORD.to_owned());
    }
    rt.click("onboarding/create-vault-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(60), |s| s
            .session
            .is_unlocked()
            || s.onboarding().is_some_and(
                |o| o.master_password_set && o.step != OnboardingStep::MasterPassword
            )),
        "the account password did not unlock the phone: {:?}",
        rt.state.onboarding().map(|o| &o.error_message)
    );
    assert_eq!(rt.state.onboarding_stage, OnboardingStage::Complete);

    let phone_worker = rt.state.worker.clone().expect("phone worker");
    {
        let phone_vault = phone_worker.open_vault_handle().expect("phone vault");
        assert_clean_first_sync(&phone_vault, &expected, "desktop->phone");
        // Unlocking restarts sync once (blob fetch scheduler); the reconnect to the desktop can
        // take a Private Base backoff round, so allow well past the UI's 60 s timeout.
        assert!(
            poll_until(&mut rt, Duration::from_secs(120), |s| s
                .first_sync
                .as_ref()
                .is_some_and(|f| f.progress.caught_up && !f.gates_workspace())),
            "phone first-sync state never completed: {:?}; phone peers {:?}",
            rt.state.first_sync,
            phone_vault.privatebase().status().map(|st| st
                .peers
                .iter()
                .map(|p| (p.state, p.pending_inbound_records, p.last_error.clone()))
                .collect::<Vec<_>>())
        );
        assert_change_propagates(&phone_vault, &desk.vault(), "desktop->phone");
    }

    // Restart the phone: it reopens locked, and the account password unlocks it.
    common::shutdown(&mut rt);
    drop(rt);
    let mut rt = phone_runtime(prepare_mobile_live_state(db));
    assert!(
        poll_until(&mut rt, Duration::from_secs(30), |s| s.session.is_locked()
            && s.onboarding_stage == OnboardingStage::Complete),
        "phone did not reopen locked"
    );
    let w = rt.state.worker.clone().expect("worker");
    w.send(WorkerCommand::UnlockPassword {
        password: secret_string(PASSWORD.to_owned()),
        configure_if_unset: false,
    });
    assert!(
        poll_until(&mut rt, Duration::from_secs(60), |s| s
            .session
            .is_unlocked()),
        "phone did not unlock after restart"
    );
    common::shutdown(&mut rt);
    desk.shutdown();
    eprintln!("first sync desktop->phone OK");
}

extern "C" fn noop_scanner() {}

// ---------------------------------------------------------------------------------------------
// 2. Phone -> desktop
// ---------------------------------------------------------------------------------------------

fn run_phone_to_desktop() {
    let container = child_container();
    // The phone is the original device: iOS host configuration + its mobile worker.
    let db = configure_ios_host(&container, None, None);
    let phone_state = prepare_mobile_live_state(db);
    let mut phone = Node {
        worker: phone_state.worker.clone().expect("phone worker"),
        inbox: phone_state.inbox.clone(),
        events: Vec::new(),
    };
    assert!(phone.wait_for(Duration::from_secs(30), |e| matches!(
        e,
        WorkerEvent::VaultOpened { .. }
    )));
    phone.create_password_and_unlock();
    let expected = seed_every_table(&phone.vault());
    let stale_dir = container.join("Stale");
    std::fs::create_dir_all(&stale_dir).expect("stale dir");
    add_stale_peer(&phone.vault(), &stale_dir);
    let encoder = phone.create_invite();
    let k = u32::try_from(encoder.fragment_count()).expect("k");

    // Brand-new desktop scans the phone's animated invite.
    let desk_dir = container.join("Desktop");
    std::fs::create_dir_all(&desk_dir).expect("desktop dir");
    let desk_db = desk_dir.join("personal.db");
    let mut desk = Node::spawn(VaultProfile::Desktop, &desk_db);
    for seq in 1..k * 6 {
        desk.worker.send(WorkerCommand::InviteScanSubmit {
            payload: secret_bytes(encoder.frame(seq)),
            pasted: false,
        });
        std::thread::sleep(Duration::from_millis(8));
        desk.pump();
        if desk.events.iter().any(|e| {
            matches!(e, WorkerEvent::InviteScanUpdate(s) if matches!(s.phase, ScanPhase::AwaitingConfirmation { .. }))
        }) {
            break;
        }
    }
    assert!(
        desk.wait_for(Duration::from_secs(30), |e| matches!(
            e,
            WorkerEvent::InviteScanUpdate(s) if matches!(s.phase, ScanPhase::AwaitingConfirmation { .. })
        )),
        "desktop never verified the phone's invite"
    );
    let desk_words = desk
        .events
        .iter()
        .find_map(|e| match e {
            WorkerEvent::InviteScanUpdate(s) => match &s.phase {
                ScanPhase::AwaitingConfirmation { words } => Some(words.clone()),
                _ => None,
            },
            _ => None,
        })
        .expect("desktop words");
    assert!(phone.wait_for(Duration::from_secs(20), |e| matches!(
        e,
        WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::SasReady { .. })
    )));
    assert_eq!(
        Some(desk_words),
        phone.sas(),
        "same 4 words on both screens"
    );
    phone
        .worker
        .send(WorkerCommand::ConfirmInviteScan { approve: true });
    assert!(
        desk.wait_for(Duration::from_secs(60), |e| matches!(
            e,
            WorkerEvent::InviteScanJoined
        )),
        "desktop did not join: {:?}",
        desk.events
    );

    // First sync delivers the account password: the desktop enters it (never creates one).
    assert!(
        desk.wait_for(Duration::from_secs(90), |e| matches!(
            e,
            WorkerEvent::FirstSyncProgress(p) if p.account_password_shared
        ) || matches!(
            e,
            WorkerEvent::AccountPasswordStatus { shared: true }
        )),
        "account password never reached the desktop: {:?}",
        desk.events
    );
    assert_never_offered_create(&desk.events, "phone->desktop");
    desk.worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(PASSWORD.to_owned()),
        configure_if_unset: true,
    });
    assert!(
        desk.wait_for(Duration::from_secs(60), |e| matches!(
            e,
            WorkerEvent::MasterPasswordConfigured
        )),
        "the account password was not accepted: {:?}",
        desk.events
    );
    {
        let desk_vault = desk.vault();
        assert_clean_first_sync(&desk_vault, &expected, "phone->desktop");
        assert!(
            desk.wait_for(Duration::from_secs(60), |e| matches!(
                e,
                WorkerEvent::FirstSyncProgress(p) if p.caught_up
            )),
            "desktop first sync never reported complete"
        );
        assert!(
            !desk.events.iter().any(|e| matches!(
                e,
                WorkerEvent::Error { message } if message.contains("wrapped") || message.contains("failed to load item")
            )),
            "first-sync error surfaced: {:?}",
            desk.events
        );
        assert_change_propagates(&desk_vault, &phone.vault(), "phone->desktop");
    }

    // Restart the desktop: reopens locked, the account password unlocks it.
    desk.shutdown();
    let mut desk = Node::spawn(VaultProfile::Desktop, &desk_db);
    let reopened = desk.events.iter().find_map(|e| match e {
        WorkerEvent::VaultOpened {
            is_locked,
            onboarding_stage,
            ..
        } => Some((*is_locked, *onboarding_stage)),
        _ => None,
    });
    assert_eq!(
        reopened,
        Some((true, OnboardingStage::Complete)),
        "reopens locked"
    );
    desk.worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(PASSWORD.to_owned()),
        configure_if_unset: false,
    });
    assert!(desk.wait_for(Duration::from_secs(60), |e| matches!(
        e,
        WorkerEvent::Unlocked(_)
    )));
    desk.shutdown();
    phone.shutdown();
    drop(phone_state);
    eprintln!("first sync phone->desktop OK");
}

fn run_child(name: &str, body: fn(), marker: &str) {
    if std::env::var_os(CHILD_MARKER).is_some() {
        body();
        return;
    }
    let home = tempfile::tempdir().expect("home");
    let home_str = home.path().to_string_lossy().into_owned();
    let out = common::run_isolated_child(name, &[("HOME", home_str.as_str())]);
    assert!(out.contains(marker), "{out}");
    println!("{out}");
}

#[test]
fn first_sync_desktop_to_fresh_phone_is_complete_clean_and_bidirectional() {
    run_child(
        "first_sync_desktop_to_fresh_phone_is_complete_clean_and_bidirectional",
        run_desktop_to_phone,
        "first sync desktop->phone OK",
    );
}

#[test]
fn first_sync_phone_to_fresh_desktop_is_complete_clean_and_bidirectional() {
    run_child(
        "first_sync_phone_to_fresh_desktop_is_complete_clean_and_bidirectional",
        run_phone_to_desktop,
        "first sync phone->desktop OK",
    );
}
