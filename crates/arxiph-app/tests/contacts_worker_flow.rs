// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Background worker & UI-event integration tests for Handles, Contacts, and Share-by-Handle
//! (`contract-handles.md` §14, H-14).
//!
//! Uses `KeystoreSelection::Memory` (for `VaultWorkerHandle`) and
//! `QuickstartKeystore::InMemoryTest` (for direct `ArxiphVault` loopback fixtures) so tests
//! never touch the host OS keychain (§0 rule 9).

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arxiph_agent::SeatAccessMode;
use arxiph_app::contacts_dispatch::apply_contacts_event;
use arxiph_app::contacts_state::{
    ContactsCommand, ContactsEvent, ShareModalState, ShareSubjectView,
};
use arxiph_app::contacts_worker::{
    ContactsWorkerState, handle_contacts_command, on_vault_unlocked,
};
use arxiph_app::state::demo_vault_state;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{
    AppState, DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_WINDOW_SIZE,
    PrivateBaseClientConfig, build_app,
};
use arxiph_crypto::secret::secret_string;
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::contacts::setup::unsubscribe_contact_notices;
use arxiph_store::contacts::{
    ContactStatus, ContactsAuth, ContactsService, ContactsSetup, ITEM_SHARE_EXPIRY_SECS,
    InboxService, LookupStatus, ShareRecipient, ShareSubject, ShareToContactRequest,
};
use arxiph_store::sends::{CreateSendRequest, SendKind};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultRole, VaultStore};
use handle_directory::testing::TestDirectory;
use privatebase::{
    Expiry, ExternalTokenProvider, LinkPassword, LockConfig, Options, QuickstartKeystore,
};
use rune::{Env, TextEdit};
use tempfile::TempDir;

const TEST_MASTER_PASSWORD: &str = "Contacts-Worker-Flow-Pass!2026";
const MSG_AUTH_REQUIRED: &str = "Sign in to Private Base to use handles.";
const MSG_LOOKUP_EXPIRED: &str = "Look the handle up again.";
const MSG_AGENT_VAULT_REFUSED: &str =
    "Agents can't join shared vaults. Share a single item with @alice-agent instead.";

struct StaticBearer(String);

impl ExternalTokenProvider for StaticBearer {
    fn token(&self) -> Result<Option<String>, String> {
        Ok(Some(self.0.clone()))
    }
}

fn spawn_memory_worker(inbox: &WorkerInbox) -> VaultWorkerHandle {
    VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic memory-keystore worker")
}

fn open_and_unlock_via_worker(worker: &VaultWorkerHandle, inbox: &WorkerInbox, path: &Path) {
    assert!(worker.send(WorkerCommand::OpenVault {
        path: path.to_path_buf(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: PrivateBaseClientConfig::default(),
    }));
    wait_for_worker_event(inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(TEST_MASTER_PASSWORD.to_owned()),
        configure_if_unset: true,
    }));
    wait_for_worker_event(inbox, Duration::from_secs(30), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    });
}

fn wait_for_worker_event(
    inbox: &WorkerInbox,
    timeout: Duration,
    mut pred: impl FnMut(&WorkerEvent) -> bool,
) -> (WorkerEvent, Vec<WorkerEvent>) {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    let mut batch = Vec::new();
    loop {
        batch.clear();
        inbox.drain_into(&mut batch);
        for event in batch.drain(..) {
            if pred(&event) {
                return (event, seen);
            }
            seen.push(event);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker event; saw {seen:?}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn drain_inbox(inbox: &WorkerInbox) -> Vec<WorkerEvent> {
    let mut events = Vec::new();
    inbox.drain_into(&mut events);
    events
}

fn shutdown_worker(worker: &VaultWorkerHandle) {
    let _ = worker.send(WorkerCommand::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !worker.is_closed() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn test_pb_options(slot: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

async fn open_in_memory_vault(dir: &Path, name: &str, slot: &str) -> Arc<ArxiphVault> {
    Arc::new(
        ArxiphVault::open(
            dir.join(format!("{name}.db")),
            VaultOpenOptions::new(name)
                .allow_unprotected_for_tests()
                .with_lock_config(LockConfig::off())
                .with_profile(VaultProfile::Desktop)
                .with_privatebase_options(test_pb_options(slot)),
        )
        .await
        .expect("open in-memory test vault"),
    )
}

fn setup_external(dir: &TestDirectory, subject: &str) -> ContactsSetup {
    let base_url = dir.base_url().to_owned();
    ContactsSetup {
        app_id_hex: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
        publishable_key: dir.publishable_key().to_owned(),
        handles_base_url: Some(base_url.clone()),
        auth: ContactsAuth::External {
            auth_base_url: base_url,
            provider: Arc::new(StaticBearer(dir.issue_test_bearer(subject))),
        },
    }
}

fn setup_signed_out(dir: &TestDirectory) -> ContactsSetup {
    ContactsSetup {
        app_id_hex: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
        publishable_key: dir.publishable_key().to_owned(),
        handles_base_url: Some(dir.base_url().to_owned()),
        auth: ContactsAuth::None,
    }
}

async fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    pred()
}

async fn close_worker_vault(vault: Arc<ArxiphVault>, state: &mut ContactsWorkerState) {
    if let Some(sub_id) = state.notice_subscription.take() {
        let _ = unsubscribe_contact_notices(&vault, sub_id);
    }
    state.wipe();
    if let Ok(owned) = Arc::try_unwrap(vault) {
        owned.close().await;
    }
}

#[test]
fn worker_unlock_configures_contacts_and_pushes_loaded() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("unlock-contacts.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_memory_worker(&inbox);

    open_and_unlock_via_worker(&worker, &inbox, &db);

    let (ev, _) = wait_for_worker_event(&inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::Contacts(ContactsEvent::Loaded(_)))
    });
    match ev {
        WorkerEvent::Contacts(ContactsEvent::Loaded(snapshot)) => {
            assert!(!snapshot.account.signed_in);
            assert!(snapshot.my_handle.is_none());
            assert!(snapshot.contacts.is_empty());
            assert!(snapshot.requests.is_empty());
            assert!(snapshot.inbox.is_empty());
        }
        other => panic!("expected ContactsEvent::Loaded, got {other:?}"),
    }

    shutdown_worker(&worker);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_claim_without_sign_in_reports_plain_error() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = TestDirectory::start(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
        .await
        .expect("start test handle directory");
    let vault = open_in_memory_vault(tmp.path(), "signed-out", "worker-claim-signed-out").await;
    let inbox = WorkerInbox::new();
    let mut worker_state = ContactsWorkerState::default();

    on_vault_unlocked(&vault, setup_signed_out(&dir), &mut worker_state, &inbox).await;
    let _ = drain_inbox(&inbox);

    let items_changed = handle_contacts_command(
        Some(&vault),
        ContactsCommand::ClaimHandle {
            input: "sky".to_owned(),
        },
        &mut worker_state,
        &inbox,
    )
    .await;
    assert!(!items_changed);

    let events = drain_inbox(&inbox);
    let err_msg = events
        .iter()
        .find_map(|ev| match ev {
            WorkerEvent::Contacts(ContactsEvent::Error { message, .. }) => Some(message.as_str()),
            _ => None,
        })
        .expect("signed-out claim must emit ContactsEvent::Error");

    assert_eq!(err_msg, MSG_AUTH_REQUIRED);
    assert!(
        !err_msg.contains("E6211") && !err_msg.contains("sky"),
        "user-facing error must not leak internal code or handle: {err_msg:?}"
    );

    close_worker_vault(vault, &mut worker_state).await;
    dir.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_lookup_then_connect_uses_cached_lookup() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = TestDirectory::start(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
        .await
        .expect("start test handle directory");

    let vault_a = open_in_memory_vault(tmp.path(), "alice", "worker-lookup-alice").await;
    let vault_b = open_in_memory_vault(tmp.path(), "bob", "worker-lookup-bob").await;
    let inbox_a = WorkerInbox::new();
    let inbox_b = WorkerInbox::new();
    let mut state_a = ContactsWorkerState::default();
    let mut state_b = ContactsWorkerState::default();

    on_vault_unlocked(
        &vault_a,
        setup_external(&dir, "user-alice"),
        &mut state_a,
        &inbox_a,
    )
    .await;
    on_vault_unlocked(
        &vault_b,
        setup_external(&dir, "user-bob"),
        &mut state_b,
        &inbox_b,
    )
    .await;
    let _ = drain_inbox(&inbox_a);
    let _ = drain_inbox(&inbox_b);

    // Alice claims @alice and publishes the epoch.
    let _ = handle_contacts_command(
        Some(&vault_a),
        ContactsCommand::ClaimHandle {
            input: "alice".to_owned(),
        },
        &mut state_a,
        &inbox_a,
    )
    .await;
    let alice_events = drain_inbox(&inbox_a);
    assert!(
        alice_events.iter().any(|e| matches!(
            e,
            WorkerEvent::Contacts(ContactsEvent::MyHandleUpdated(Some(h))) if h.handle == "alice"
        )),
        "Alice must receive MyHandleUpdated(Some(alice)); saw {alice_events:?}"
    );
    dir.publish_epoch().await.expect("publish epoch");

    // Bob looks up @alice -> cached ResolvedHandle returned via LookupReady.
    let _ = handle_contacts_command(
        Some(&vault_b),
        ContactsCommand::LookupHandle {
            input: "@alice".to_owned(),
        },
        &mut state_b,
        &inbox_b,
    )
    .await;
    let lookup = drain_inbox(&inbox_b)
        .into_iter()
        .find_map(|ev| match ev {
            WorkerEvent::Contacts(ContactsEvent::LookupReady(view)) => Some(*view),
            _ => None,
        })
        .expect("Bob must receive LookupReady for @alice");
    assert_eq!(lookup.status, LookupStatus::New);
    assert_eq!(lookup.handle.as_deref(), Some("alice"));
    assert!(lookup.lookup_id >= 1);
    assert!(!lookup.security_code.is_empty());

    // ConnectLookup consumes the cached lookup_id and creates an outgoing request.
    let _ = handle_contacts_command(
        Some(&vault_b),
        ContactsCommand::ConnectLookup {
            lookup_id: lookup.lookup_id,
            intro: Some("Hi Alice".to_owned()),
        },
        &mut state_b,
        &inbox_b,
    )
    .await;
    let connected = drain_inbox(&inbox_b)
        .into_iter()
        .find_map(|ev| match ev {
            WorkerEvent::Contacts(ContactsEvent::ContactUpdated(c)) => Some(c),
            _ => None,
        })
        .expect("ConnectLookup must emit ContactUpdated");
    assert_eq!(connected.status, ContactStatus::WaitingForThem);
    assert_eq!(connected.handle.as_deref(), Some("alice"));

    // Reusing the same lookup_id fails with plain validation error, proving cache consumption.
    let _ = handle_contacts_command(
        Some(&vault_b),
        ContactsCommand::ConnectLookup {
            lookup_id: lookup.lookup_id,
            intro: None,
        },
        &mut state_b,
        &inbox_b,
    )
    .await;
    let reuse_err = drain_inbox(&inbox_b)
        .into_iter()
        .find_map(|ev| match ev {
            WorkerEvent::Contacts(ContactsEvent::Error { message, .. }) => Some(message),
            _ => None,
        })
        .expect("reusing consumed lookup_id must emit ContactsEvent::Error");
    assert_eq!(reuse_err, MSG_LOOKUP_EXPIRED);

    close_worker_vault(vault_a, &mut state_a).await;
    close_worker_vault(vault_b, &mut state_b).await;
    dir.shutdown().await;
}

#[test]
fn worker_share_error_routes_to_share_modal() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("share-error.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_memory_worker(&inbox);

    open_and_unlock_via_worker(&worker, &inbox, &db);
    wait_for_worker_event(&inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::Contacts(ContactsEvent::Loaded(_)))
    });

    // Request a disallowed SharedVault invite to an agent address (fails deterministically offline).
    assert!(worker.send(WorkerCommand::Contacts(ContactsCommand::Share {
        request: Box::new(ShareToContactRequest {
            recipient: ShareRecipient::Handle {
                input: "@alice-agent".to_owned(),
            },
            subject: ShareSubject::SharedVault {
                share_id: "share-team-1".to_owned(),
                name: "Team Vault".to_owned(),
                role: VaultRole::Editor,
            },
            message: None,
        }),
    })));

    let (ev, _) = wait_for_worker_event(&inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::Contacts(ContactsEvent::Error { .. }))
    });
    let contacts_err = match ev {
        WorkerEvent::Contacts(err_ev) => err_ev,
        other => panic!("expected ContactsEvent::Error, got {other:?}"),
    };

    // Route the worker event into an unlocked AppState with an open share modal.
    let mut app_state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
    if let Some(u) = app_state.unlocked_mut() {
        u.contacts.share_modal = Some(ShareModalState {
            subject: ShareSubjectView::SharedVault {
                share_id: "share-team-1".to_owned(),
                name: "Team Vault".to_owned(),
            },
            recipient_edit: TextEdit::new("@alice-agent".to_owned()),
            selected_contact_id: None,
            message_edit: TextEdit::new(String::new()),
            role: VaultRole::Editor,
            busy: true,
            error_message: None,
            done_message: None,
            pending_url: None,
            pending_new_send: None,
            pending_new_request: None,
            item_picker: None,
            resolved: None,
            resolving: false,
        });
    }

    let mut rt = build_app(app_state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.update(|s, tx| {
        let now = s.clock;
        apply_contacts_event(s, contacts_err, now, tx);
    });
    rt.frame(1.0 / 60.0);

    let modal = rt
        .state
        .unlocked()
        .expect("unlocked")
        .contacts
        .share_modal
        .as_ref()
        .expect("share modal must stay open to display inline error");
    assert!(!modal.busy, "share modal busy flag must clear on error");
    assert_eq!(
        modal.error_message.as_deref(),
        Some(MSG_AGENT_VAULT_REFUSED)
    );
    assert!(
        rt.find("share-contact/modal").is_some(),
        "share modal must remain mounted with inline error"
    );

    shutdown_worker(&worker);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_save_inbox_for_agent_opens_seat_modal() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = TestDirectory::start(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
        .await
        .expect("start test handle directory");

    let vault_a = open_in_memory_vault(tmp.path(), "sender", "worker-agent-sender").await;
    // Private Base serves a device-reached Send only while the sender's sync services run.
    vault_a.start_sync().await.expect("sender serves its Sends");
    let vault_b = open_in_memory_vault(tmp.path(), "owner", "worker-agent-owner").await;
    let inbox_a = WorkerInbox::new();
    let inbox_b = WorkerInbox::new();
    let mut state_a = ContactsWorkerState::default();
    let mut state_b = ContactsWorkerState::default();

    on_vault_unlocked(
        &vault_a,
        setup_external(&dir, "user-sender"),
        &mut state_a,
        &inbox_a,
    )
    .await;
    on_vault_unlocked(
        &vault_b,
        setup_external(&dir, "user-owner"),
        &mut state_b,
        &inbox_b,
    )
    .await;
    let _ = drain_inbox(&inbox_a);
    let _ = drain_inbox(&inbox_b);

    // Claim handles and connect both vaults.
    let _ = handle_contacts_command(
        Some(&vault_a),
        ContactsCommand::ClaimHandle {
            input: "alice".to_owned(),
        },
        &mut state_a,
        &inbox_a,
    )
    .await;
    let _ = handle_contacts_command(
        Some(&vault_b),
        ContactsCommand::ClaimHandle {
            input: "bob".to_owned(),
        },
        &mut state_b,
        &inbox_b,
    )
    .await;
    dir.publish_epoch().await.expect("publish epoch");
    let _ = drain_inbox(&inbox_a);
    let _ = drain_inbox(&inbox_b);

    let _ = handle_contacts_command(
        Some(&vault_a),
        ContactsCommand::LookupHandle {
            input: "@bob".to_owned(),
        },
        &mut state_a,
        &inbox_a,
    )
    .await;
    let bob_lookup = drain_inbox(&inbox_a)
        .into_iter()
        .find_map(|ev| match ev {
            WorkerEvent::Contacts(ContactsEvent::LookupReady(v)) => Some(*v),
            _ => None,
        })
        .expect("lookup @bob");

    let _ = handle_contacts_command(
        Some(&vault_a),
        ContactsCommand::ConnectLookup {
            lookup_id: bob_lookup.lookup_id,
            intro: Some("Connecting for agent handoff".to_owned()),
        },
        &mut state_a,
        &inbox_a,
    )
    .await;

    let got_request = wait_until(Duration::from_secs(10), || {
        ContactsService::new(&vault_b)
            .requests()
            .is_ok_and(|reqs| !reqs.is_empty())
    })
    .await;
    assert!(got_request, "Bob must receive Alice's connect request");
    let alice_on_bob = ContactsService::new(&vault_b).requests().expect("requests")[0]
        .contact
        .contact_id
        .clone();

    let _ = handle_contacts_command(
        Some(&vault_b),
        ContactsCommand::AcceptRequest {
            contact_id: alice_on_bob,
        },
        &mut state_b,
        &inbox_b,
    )
    .await;

    let alice_connected = wait_until(Duration::from_secs(10), || {
        ContactsService::new(&vault_a)
            .list()
            .is_ok_and(|list| list.iter().any(|c| c.status == ContactStatus::Connected))
    })
    .await;
    assert!(alice_connected, "Alice must observe Bob's accept");
    let _ = drain_inbox(&inbox_a);
    let _ = drain_inbox(&inbox_b);

    // Alice shares a credential Send to @bob-agent.
    let send_req = CreateSendRequest {
        name: "Staging Deploy Credential".to_owned(),
        kind: SendKind::Credential,
        source_item_id: None,
        text: None,
        username: Some("deploy-bot".to_owned()),
        password: Some(secret_string("Agent-Secret-Token!2026".to_owned())),
        notes: None,
        file_name: None,
        file_mime: None,
        file_bytes: None,
        hide_sender: false,
        expires: Expiry::After(Duration::from_secs(ITEM_SHARE_EXPIRY_SECS)),
        password_mode: LinkPassword::None,
        max_opens: Some(5),
        link_base: None,
        available_offline: false,
    };
    let _ = handle_contacts_command(
        Some(&vault_a),
        ContactsCommand::Share {
            request: Box::new(ShareToContactRequest {
                recipient: ShareRecipient::Handle {
                    input: "@bob-agent".to_owned(),
                },
                subject: ShareSubject::NewSend {
                    request: Box::new(send_req),
                },
                message: Some("Use for staging deploys".to_owned()),
            }),
        },
        &mut state_a,
        &inbox_a,
    )
    .await;
    let share_events = drain_inbox(&inbox_a);
    assert!(
        share_events
            .iter()
            .any(|e| matches!(e, WorkerEvent::Contacts(ContactsEvent::Shared(_)))),
        "Alice share to @bob-agent must succeed; saw {share_events:?}"
    );

    // Bob receives the delivery flagged for_agent and saves it with grant_to_agent = true.
    let got_agent_entry = wait_until(Duration::from_secs(10), || {
        InboxService::new(&vault_b)
            .list()
            .is_ok_and(|entries| entries.iter().any(|e| e.for_agent))
    })
    .await;
    assert!(got_agent_entry, "Bob must receive for_agent inbox entry");
    let agent_entry = InboxService::new(&vault_b)
        .list()
        .expect("inbox list")
        .into_iter()
        .find(|e| e.for_agent)
        .expect("for_agent entry");

    // The sender's link service registers the new Send on its next tick; retry while the
    // link is not reachable yet (each failed attempt pushes a ContactsEvent::Error).
    // This local fixture serves Sends over loopback LAN with no public relay or Virtual Device.
    vault_b.set_allow_loopback_links_for_tests(true);
    let deadline = Instant::now() + Duration::from_secs(30);
    let vault_changed = loop {
        let changed = handle_contacts_command(
            Some(&vault_b),
            ContactsCommand::SaveInboxEntry {
                entry_id: agent_entry.id.clone(),
                password: None,
                grant_to_agent: true,
            },
            &mut state_b,
            &inbox_b,
        )
        .await;
        if changed || Instant::now() >= deadline {
            break changed;
        }
        let _ = drain_inbox(&inbox_b);
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert!(
        vault_changed,
        "SaveInboxEntry must return true so the worker schedules RefreshVault"
    );

    let saved_event = drain_inbox(&inbox_b)
        .into_iter()
        .find_map(|ev| match ev {
            WorkerEvent::Contacts(
                ev @ ContactsEvent::InboxSaved {
                    grant_to_agent: true,
                    ..
                },
            ) => Some(ev),
            _ => None,
        })
        .expect("SaveInboxEntry must emit InboxSaved { grant_to_agent: true }");

    let saved_item_id = match &saved_event {
        ContactsEvent::InboxSaved { item_id, .. } => *item_id,
        _ => unreachable!(),
    };
    assert!(
        vault_b.get_item(saved_item_id).await.is_ok(),
        "saved inbox item must exist in recipient vault"
    );

    // Applying InboxSaved { grant_to_agent: true } opens seat_modal with use-only single-item scope.
    let mut app_state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
    if let Some(u) = app_state.unlocked_mut() {
        u.nav = arxiph_app::NavSection::ContactsInbox;
    }
    let mut rt = build_app(app_state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.update(|s, tx| {
        let now = s.clock;
        apply_contacts_event(s, saved_event, now, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("seats/grant-modal").is_some(),
        "the grant dialog must show over the Inbox, not only on Agent Seats"
    );

    let seat_modal = &rt.state.unlocked().expect("unlocked").seat_modal;
    assert!(
        seat_modal.open,
        "InboxSaved with grant_to_agent=true must open unlocked.seat_modal"
    );
    assert_eq!(seat_modal.selected_item_ids, vec![saved_item_id]);
    assert_eq!(seat_modal.access_mode, SeatAccessMode::UseOnly);
    assert!(!seat_modal.allow_proposals);
    assert!(!seat_modal.include_attachments);

    close_worker_vault(vault_a, &mut state_a).await;
    close_worker_vault(vault_b, &mut state_b).await;
    dir.shutdown().await;
}

/// Owner report: "@sky" stuck on "Publishing…" although the directory had it. After a claim the
/// worker keeps checking the directory (Private Base only marks a handle published from a
/// monitor run) and pushes a snapshot with `published: true`, with no lock and unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_claim_turns_published_without_unlock() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = TestDirectory::start(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
        .await
        .expect("start test handle directory");
    let vault = open_in_memory_vault(tmp.path(), "sky", "worker-publish-sky").await;
    let inbox = WorkerInbox::new();
    let mut state = ContactsWorkerState::default();
    on_vault_unlocked(&vault, setup_external(&dir, "user-sky"), &mut state, &inbox).await;
    let _ = drain_inbox(&inbox);

    let _ = handle_contacts_command(
        Some(&vault),
        ContactsCommand::ClaimHandle {
            input: "sky".to_owned(),
        },
        &mut state,
        &inbox,
    )
    .await;
    dir.publish_epoch().await.expect("publish epoch");

    // First automatic check runs at once, the retry after ~10 s sees the published epoch.
    let mut seen = Vec::new();
    let published = wait_until(Duration::from_secs(40), || {
        inbox.drain_into(&mut seen);
        seen.iter().any(|e| {
            matches!(
                e,
                WorkerEvent::Contacts(ContactsEvent::Loaded(snap))
                    if snap.my_handle.as_ref().is_some_and(|h| h.published)
                        && snap.directory.last_check_unix_secs.is_some()
            )
        })
    })
    .await;
    assert!(published, "handle never turned published; saw {seen:?}");
    assert!(
        seen.iter()
            .any(|e| matches!(e, WorkerEvent::Contacts(ContactsEvent::DirectoryChecking))),
        "automatic directory check announced"
    );
    close_worker_vault(vault, &mut state).await;
}

/// Owner report 20:10: after an app update the Account card was signed out with no handle. The
/// security-key unlock task used to push `Unlocked` itself and skip Private Base hosted auth and
/// handles; it now sends `CompleteUnlock`, which must run the full post-unlock attach: an
/// unlocked snapshot and a contacts snapshot from configured hosted auth.
#[test]
fn complete_unlock_attaches_hosted_auth_and_handles() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("complete-unlock.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_memory_worker(&inbox);
    open_and_unlock_via_worker(&worker, &inbox, &db);
    let _ = wait_for_worker_event(&inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::Contacts(ContactsEvent::Loaded(_)))
    });
    let _ = drain_inbox(&inbox);

    assert!(worker.send(WorkerCommand::CompleteUnlock));
    let (_, before) = wait_for_worker_event(
        &inbox,
        Duration::from_secs(20),
        |e| matches!(e, WorkerEvent::Contacts(ContactsEvent::Loaded(snap)) if snap.account.configured),
    );
    assert!(
        before.iter().any(|e| matches!(e, WorkerEvent::Unlocked(_))),
        "CompleteUnlock pushes the unlocked snapshot first; saw {before:?}"
    );

    // Locked: nothing to complete, no snapshot leaks out.
    assert!(worker.send(WorkerCommand::Lock));
    let _ = wait_for_worker_event(&inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::VaultLocked { .. })
    });
    let _ = drain_inbox(&inbox);
    assert!(worker.send(WorkerCommand::CompleteUnlock));
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !drain_inbox(&inbox)
            .iter()
            .any(|e| matches!(e, WorkerEvent::Unlocked(_))),
        "a locked vault is never reported unlocked"
    );
    shutdown_worker(&worker);
}
