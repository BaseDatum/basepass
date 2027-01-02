// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Two-vault loopback integration tests for `arxiph-store::contacts` (§14, lane H-05).
//!
//! Uses `privatebase::QuickstartKeystore::InMemoryTest` and an in-process `TestDirectory`
//! (zero host OS keychain access, zero live hosted network calls).

#![cfg(feature = "full")]
#![forbid(unsafe_code)]

mod contacts_support;

use std::time::Duration;

use arxiph_core::handles::security_code_groups;
use arxiph_core::ids::ItemId;
use arxiph_core::item::ItemContent;
use arxiph_crypto::secret::ExposeSecret;
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::schema::get_nickname;
use arxiph_store::contacts::{
    ContactStatus, ContactsService, DeliveryRecordKind, DeliveryState, HandleService,
    InboxEntryKind, InboxService, LookupStatus, ShareRecipient, ShareService, ShareSubject,
    ShareToContactRequest, TrustState, configure_contacts,
};
use arxiph_store::sends::SendKind;
use arxiph_store::{
    ArxiphVault, ItemType, VaultOpenOptions, VaultProfile, VaultRole, VaultStore as _,
    create_shared_vault_with_id,
};
use link_core::{LINK_FLAG_COLLECT, decode_link_url};
use privatebase::roles::Role;
use privatebase::shares::ShareOptions;
use tempfile::TempDir;

use contacts_support::{
    TEST_NOW_MS, WAIT_TIMEOUT, connect_pair, open_vault, sample_data_request,
    sample_login_send_request, setup_for, start_directory, test_pb_options, wait_until,
};

/// Tests that open a device-served Send hold this lock: Private Base runs one process-wide LAN
/// link listener, and two senders serving Sends at once in one test process race for it.
static LINK_SERVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One runtime for every loopback test: Private Base's process-wide Share-by-Link hub binds its
/// LAN listener to the runtime of the first vault that registers a link, so per-test runtimes
/// would kill the listener for every later test when the first one finishes.
fn shared_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("shared loopback test runtime")
    })
}

#[test]
fn two_vaults_claim_lookup_connect_accept_and_codes_match() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;

        let alice = open_vault(tmp.path(), "alice").await;
        let bob = open_vault(tmp.path(), "bob").await;
        configure_contacts(&alice, setup_for(&dir, "user-alice")).expect("configure alice");
        configure_contacts(&bob, setup_for(&dir, "user-bob")).expect("configure bob");

        let alice_handles = HandleService::new(&alice);
        let bob_handles = HandleService::new(&bob);

        let claimed_alice = alice_handles
            .claim("@Alice", TEST_NOW_MS)
            .await
            .expect("alice claims handle");
        assert_eq!(claimed_alice.handle, "alice");
        assert_eq!(
            alice_handles
                .agent_address()
                .expect("agent address")
                .as_deref(),
            Some("@alice-agent")
        );

        let claimed_bob = bob_handles
            .claim("bob", TEST_NOW_MS)
            .await
            .expect("bob claims handle");
        assert_eq!(claimed_bob.handle, "bob");
        dir.publish_epoch().await.expect("publish epoch");

        let alice_contacts = ContactsService::new(&alice);
        let bob_contacts = ContactsService::new(&bob);
        let mut cache = LookupCache::default();

        let lookup = alice_contacts
            .lookup_handle("@bob", &mut cache)
            .await
            .expect("alice resolves bob");
        assert_eq!(lookup.status, LookupStatus::New);
        assert_eq!(lookup.handle.as_deref(), Some("bob"));
        assert!(!lookup.for_agent);
        assert!(!lookup.from_link);
        assert_eq!(security_code_groups(&lookup.security_code).len(), 12);

        // LookupView Debug must redact handle and security_code (§11.3.1).
        let lookup_dbg = format!("{lookup:?}");
        assert!(!lookup_dbg.contains("bob"));
        assert!(!lookup_dbg.contains(&lookup.security_code));

        let outgoing = alice_contacts
            .connect_lookup(lookup.lookup_id, Some("hi bob"), &mut cache, TEST_NOW_MS)
            .await
            .expect("alice sends connect request");
        assert_eq!(outgoing.status, ContactStatus::WaitingForThem);
        assert_eq!(outgoing.trust, TrustState::Unverified);

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_contacts.requests().is_ok_and(|reqs| reqs.len() == 1)
            })
            .await,
            "bob should receive alice's connect request"
        );
        let incoming = bob_contacts
            .requests()
            .expect("bob requests")
            .pop()
            .expect("one incoming request");
        assert_eq!(incoming.intro.as_deref(), Some("hi bob"));
        assert_eq!(incoming.contact.status, ContactStatus::WantsToConnect);
        let bob_contact_id = incoming.contact.contact_id;

        let accepted = bob_contacts
            .accept_request(&bob_contact_id, TEST_NOW_MS + 1_000)
            .await
            .expect("bob accepts");
        assert_eq!(accepted.status, ContactStatus::Connected);

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                alice_contacts
                    .get(&outgoing.contact_id)
                    .is_ok_and(|c| c.status == ContactStatus::Connected)
            })
            .await,
            "alice should observe bob's acceptance"
        );

        let (alice_digits, _alice_qr) = alice_contacts
            .security_code(&outgoing.contact_id)
            .expect("alice security code");
        let (bob_digits, _bob_qr) = bob_contacts
            .security_code(&bob_contact_id)
            .expect("bob security code");
        assert_eq!(alice_digits, bob_digits);
        assert_eq!(security_code_groups(&alice_digits).len(), 12);

        alice.close().await;
        bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn verify_by_qr_marks_verified_and_mismatch_fails() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

        let alice_contacts = ContactsService::new(&pair.alice);
        let bob_contacts = ContactsService::new(&pair.bob);

        let (alice_digits, alice_qr) = alice_contacts
            .security_code(&pair.alice_bob_id)
            .expect("alice security code");
        let (bob_digits, _bob_qr) = bob_contacts
            .security_code(&pair.bob_alice_id)
            .expect("bob security code");
        assert_eq!(alice_digits, bob_digits);

        let wrong_qr = concat!(
            "privatebase-contact-verify:v1:",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        assert!(
            bob_contacts
                .mark_verified(&pair.bob_alice_id, Some(wrong_qr), TEST_NOW_MS)
                .is_err(),
            "mismatched verify QR must fail"
        );
        assert_eq!(
            bob_contacts
                .get(&pair.bob_alice_id)
                .expect("bob contact")
                .trust,
            TrustState::Unverified
        );

        let verified = bob_contacts
            .mark_verified(
                &pair.bob_alice_id,
                Some(alice_qr.expose_secret()),
                TEST_NOW_MS + 1_000,
            )
            .expect("matching QR marks contact verified");
        assert_eq!(verified.trust, TrustState::Verified);

        let manual = alice_contacts
            .mark_verified(&pair.alice_bob_id, None, TEST_NOW_MS + 2_000)
            .expect("manual verify succeeds");
        assert_eq!(manual.trust, TrustState::Verified);

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

/// Private Base serves a device-reached Send only from a vault with sync running, and its link
/// service registers the new link on its next tick; retry the open while the link is not yet
/// reachable (`E7802`).
async fn preview_when_served(
    inbox: &InboxService<'_>,
    entry_id: &str,
) -> arxiph_store::contacts::ReceivedSendPreview {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        match inbox.preview(entry_id, None).await {
            Ok(preview) => return preview,
            Err(err)
                if err.privatebase_code() == Some(7802)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(err) => panic!("preview received Send: {err:?}"),
        }
    }
}

#[test]
fn share_login_copy_arrives_in_inbox_and_saves_to_vault() {
    shared_runtime().block_on(async {
        let _serving = LINK_SERVING.lock().await;
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;
        pair.alice
            .start_sync()
            .await
            .expect("alice serves her Sends");

        let source_item_id = ItemId::new_v7(TEST_NOW_MS, [0x21; 10]);
        let send_req = sample_login_send_request(
            "Prod DB",
            "admin@example.com",
            "S3cr3t-Login-Copy!",
            Some(source_item_id),
        );
        let mut cache = LookupCache::default();
        let outcome = ShareService::new(&pair.alice)
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Contact {
                        contact_id: pair.alice_bob_id.clone(),
                    },
                    subject: ShareSubject::NewSend {
                        request: Box::new(send_req),
                    },
                    message: Some("here is the login".to_owned()),
                },
                &mut cache,
                TEST_NOW_MS,
            )
            .await
            .expect("share login copy");
        assert_eq!(outcome.delivery.kind, DeliveryRecordKind::Item);
        assert!(!outcome.delivery.for_agent);
        assert_eq!(outcome.delivery.state, DeliveryState::Sent);
        assert!(outcome.send.is_some());

        let bob_inbox = InboxService::new(&pair.bob).allow_loopback_for_tests();
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_inbox
                    .list()
                    .is_ok_and(|entries| entries.iter().any(|e| e.kind == InboxEntryKind::Item))
            })
            .await,
            "bob should receive shared item in inbox"
        );

        let entry = bob_inbox
            .list()
            .expect("bob inbox")
            .into_iter()
            .find(|e| e.kind == InboxEntryKind::Item)
            .expect("item entry present");
        assert!(!entry.for_agent);
        assert_eq!(entry.title.as_deref(), Some("Prod DB"));
        assert_eq!(entry.message.as_deref(), Some("here is the login"));

        let preview = preview_when_served(&bob_inbox, &entry.id).await;
        assert_eq!(preview.kind, SendKind::Credential);
        assert_eq!(preview.username.as_deref(), Some("admin@example.com"));
        assert!(preview.has_secret);
        assert!(!preview.for_agent);

        let saved_id = bob_inbox
            .save_to_vault(&entry.id, None, None, TEST_NOW_MS + 2_000)
            .await
            .expect("save received login to vault");
        let saved = pair.bob.get_item(saved_id).await.expect("load saved item");
        assert_eq!(saved.metadata.item_type, ItemType::Login);
        assert_eq!(saved.metadata.title, "Prod DB");
        match &saved.payload.content {
            ItemContent::Login(login) => {
                assert_eq!(login.username.as_deref(), Some("admin@example.com"));
                assert_eq!(
                    login.password.as_ref().map(ExposeSecret::expose_secret),
                    Some("S3cr3t-Login-Copy!")
                );
            }
            other => panic!("expected Login item, got {other:?}"),
        }

        assert!(
            bob_inbox
                .list()
                .expect("inbox after save")
                .iter()
                .all(|e| e.id != entry.id),
            "saving an inbox item must dismiss its envelope"
        );

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn share_to_typed_handle_queues_until_accept() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;

        let alice = open_vault(tmp.path(), "alice").await;
        let bob = open_vault(tmp.path(), "bob").await;
        configure_contacts(&alice, setup_for(&dir, "user-alice")).expect("configure alice");
        configure_contacts(&bob, setup_for(&dir, "user-bob")).expect("configure bob");

        HandleService::new(&alice)
            .claim("alice", TEST_NOW_MS)
            .await
            .expect("alice claim");
        HandleService::new(&bob)
            .claim("bob", TEST_NOW_MS)
            .await
            .expect("bob claim");
        dir.publish_epoch().await.expect("publish epoch");

        let mut cache = LookupCache::default();
        let outcome = ShareService::new(&alice)
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Handle {
                        input: "@bob".to_owned(),
                    },
                    subject: ShareSubject::NewSend {
                        request: Box::new(sample_login_send_request(
                            "Queued Secret",
                            "ops@example.com",
                            "Qu3u3d-Pass!",
                            None,
                        )),
                    },
                    message: Some("arrives after accept".to_owned()),
                },
                &mut cache,
                TEST_NOW_MS,
            )
            .await
            .expect("share to typed handle queues delivery");
        assert_eq!(outcome.delivery.state, DeliveryState::QueuedUntilAccepted);
        assert_eq!(outcome.contact.status, ContactStatus::WaitingForThem);

        let bob_contacts = ContactsService::new(&bob);
        let bob_inbox = InboxService::new(&bob);
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_contacts.requests().is_ok_and(|reqs| reqs.len() == 1)
            })
            .await,
            "bob should receive connect request first"
        );
        assert!(
            bob_inbox
                .list()
                .expect("bob inbox before accept")
                .iter()
                .all(|e| e.kind == InboxEntryKind::ConnectRequest),
            "payload must not reach recipient before connect request is accepted"
        );

        let req_id = bob_contacts
            .requests()
            .expect("bob requests")
            .pop()
            .expect("one request")
            .contact
            .contact_id;
        bob_contacts
            .accept_request(&req_id, TEST_NOW_MS + 1_000)
            .await
            .expect("bob accepts");

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_inbox
                    .list()
                    .is_ok_and(|entries| entries.iter().any(|e| e.kind == InboxEntryKind::Send))
            })
            .await,
            "queued send should flush and arrive in bob's inbox after acceptance"
        );

        alice.close().await;
        bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn agent_address_delivery_is_flagged_for_agent() {
    shared_runtime().block_on(async {
        let _serving = LINK_SERVING.lock().await;
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;
        pair.alice
            .start_sync()
            .await
            .expect("alice serves her Sends");

        let mut cache = LookupCache::default();
        let outcome = ShareService::new(&pair.alice)
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Handle {
                        input: "@bob-agent".to_owned(),
                    },
                    subject: ShareSubject::NewSend {
                        request: Box::new(sample_login_send_request(
                            "CI Bot Token",
                            "ci-bot",
                            "agent-secret-token",
                            None,
                        )),
                    },
                    message: Some("for your build agent".to_owned()),
                },
                &mut cache,
                TEST_NOW_MS,
            )
            .await
            .expect("share to @bob-agent");
        assert!(outcome.delivery.for_agent);

        let bob_inbox = InboxService::new(&pair.bob).allow_loopback_for_tests();
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_inbox
                    .list()
                    .is_ok_and(|entries| entries.iter().any(|e| e.for_agent))
            })
            .await,
            "agent-addressed delivery should arrive flagged for_agent"
        );

        let entry = bob_inbox
            .list()
            .expect("bob inbox")
            .into_iter()
            .find(|e| e.for_agent)
            .expect("for_agent entry present");
        assert!(entry.for_agent);
        let preview = preview_when_served(&bob_inbox, &entry.id).await;
        assert!(preview.for_agent);

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn shared_vault_invite_to_contact_appears_in_inbox() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

        let (share_id, _initial_invite) =
            create_shared_vault_with_id(&pair.alice, ShareOptions::role(Role::Editor))
                .await
                .expect("alice creates shared vault");

        let mut cache = LookupCache::default();
        let outcome = ShareService::new(&pair.alice)
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Contact {
                        contact_id: pair.alice_bob_id.clone(),
                    },
                    subject: ShareSubject::SharedVault {
                        share_id: share_id.clone(),
                        name: "Team Secrets".to_owned(),
                        role: VaultRole::Editor,
                    },
                    message: None,
                },
                &mut cache,
                TEST_NOW_MS,
            )
            .await
            .expect("invite contact to shared vault");
        assert_eq!(outcome.delivery.kind, DeliveryRecordKind::VaultInvite);
        assert_eq!(
            outcome.delivery.share_id.as_deref(),
            Some(share_id.as_str())
        );

        let bob_inbox = InboxService::new(&pair.bob);
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_inbox.list().is_ok_and(|entries| {
                    entries
                        .iter()
                        .any(|e| e.kind == InboxEntryKind::SharedVaultInvite)
                })
            })
            .await,
            "bob should see shared vault invitation in inbox"
        );

        let entry = bob_inbox
            .list()
            .expect("bob inbox")
            .into_iter()
            .find(|e| e.kind == InboxEntryKind::SharedVaultInvite)
            .expect("shared vault invite entry");
        let invite_url = bob_inbox
            .vault_invite_url(&entry.id)
            .expect("read vault invite url");
        assert!(
            invite_url
                .expose_secret()
                .starts_with("privatebase://share/v1/")
        );

        bob_inbox.dismiss(&entry.id).expect("dismiss vault invite");
        assert!(
            bob_inbox
                .list()
                .expect("inbox after dismiss")
                .iter()
                .all(|e| e.id != entry.id)
        );

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn request_by_handle_arrives_as_request_entry() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

        let mut cache = LookupCache::default();
        let outcome = ShareService::new(&pair.alice)
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Handle {
                        input: "@bob".to_owned(),
                    },
                    subject: ShareSubject::NewRequest {
                        request: Box::new(sample_data_request("Staging API Token")),
                    },
                    message: Some("need this for deploy".to_owned()),
                },
                &mut cache,
                TEST_NOW_MS,
            )
            .await
            .expect("send request by handle");
        assert_eq!(outcome.delivery.kind, DeliveryRecordKind::Request);
        assert!(outcome.request.is_some());
        assert!(outcome.delivery.request_id.is_some());

        let bob_inbox = InboxService::new(&pair.bob).allow_loopback_for_tests();
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_inbox
                    .list()
                    .is_ok_and(|entries| entries.iter().any(|e| e.kind == InboxEntryKind::Request))
            })
            .await,
            "bob should receive request entry in inbox"
        );

        let entry = bob_inbox
            .list()
            .expect("bob inbox")
            .into_iter()
            .find(|e| e.kind == InboxEntryKind::Request)
            .expect("request inbox entry");
        assert_eq!(entry.title.as_deref(), Some("Staging API Token"));
        let url = bob_inbox.link_url(&entry.id).expect("request link url");
        let frag = decode_link_url(url.expose_secret()).expect("decode request link url");
        assert!(frag.has_flag(LINK_FLAG_COLLECT));

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn block_drops_later_requests() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;

        // Bob connects to Alice so Alice has never sent a connect request (avoids sender-side
        // 7-day repeat cooldown when Alice later tries to reconnect after Bob blocks her).
        let alice = open_vault(tmp.path(), "alice").await;
        let bob = open_vault(tmp.path(), "bob").await;
        configure_contacts(&alice, setup_for(&dir, "user-alice")).expect("configure alice");
        configure_contacts(&bob, setup_for(&dir, "user-bob")).expect("configure bob");

        HandleService::new(&alice)
            .claim("alice", TEST_NOW_MS)
            .await
            .expect("alice claim");
        HandleService::new(&bob)
            .claim("bob", TEST_NOW_MS)
            .await
            .expect("bob claim");
        dir.publish_epoch().await.expect("publish epoch");

        let alice_contacts = ContactsService::new(&alice);
        let bob_contacts = ContactsService::new(&bob);
        let mut bob_cache = LookupCache::default();
        let bob_lookup = bob_contacts
            .lookup_handle("@alice", &mut bob_cache)
            .await
            .expect("bob resolves alice");
        let bob_alice_id = bob_contacts
            .connect_lookup(bob_lookup.lookup_id, None, &mut bob_cache, TEST_NOW_MS)
            .await
            .expect("bob connects to alice")
            .contact_id;

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                alice_contacts.requests().is_ok_and(|reqs| reqs.len() == 1)
            })
            .await,
            "alice receives bob's connect request"
        );
        let alice_bob_id = alice_contacts
            .requests()
            .expect("alice requests")
            .pop()
            .expect("one request")
            .contact
            .contact_id;
        alice_contacts
            .accept_request(&alice_bob_id, TEST_NOW_MS + 1_000)
            .await
            .expect("alice accepts");
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_contacts
                    .get(&bob_alice_id)
                    .is_ok_and(|c| c.status == ContactStatus::Connected)
            })
            .await,
            "bob sees alice connected"
        );

        // Bob blocks Alice; Alice removes Bob and tries to send a fresh connect request.
        let blocked = bob_contacts
            .block(&bob_alice_id, TEST_NOW_MS + 2_000)
            .expect("bob blocks alice");
        assert_eq!(blocked.status, ContactStatus::Blocked);

        alice_contacts
            .remove(&alice_bob_id, TEST_NOW_MS + 3_000)
            .await
            .expect("alice removes bob");

        let mut alice_cache = LookupCache::default();
        let alice_lookup = alice_contacts
            .lookup_handle("@bob", &mut alice_cache)
            .await
            .expect("alice resolves bob");
        alice_contacts
            .connect_lookup(
                alice_lookup.lookup_id,
                Some("please reconnect"),
                &mut alice_cache,
                TEST_NOW_MS + 4_000,
            )
            .await
            .expect("alice posts fresh connect request");

        // Allow at least one 2s scheduler poll tick on Bob; the blocked sender's request is dropped.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            bob_contacts.requests().expect("bob requests").is_empty(),
            "requests from a blocked contact key must be dropped silently"
        );
        assert_eq!(
            bob_contacts
                .get(&bob_alice_id)
                .expect("blocked contact preserved")
                .status,
            ContactStatus::Blocked
        );

        alice.close().await;
        bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn reset_identity_flips_trust_to_key_changed() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

        let bob_contacts = ContactsService::new(&pair.bob);
        let verified = bob_contacts
            .mark_verified(&pair.bob_alice_id, None, TEST_NOW_MS)
            .expect("bob verifies alice");
        assert_eq!(verified.trust, TrustState::Verified);

        HandleService::new(&pair.alice)
            .reset_contact_identity(TEST_NOW_MS + 1_000)
            .await
            .expect("alice resets contact identity");

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_contacts
                    .get(&pair.bob_alice_id)
                    .is_ok_and(|c| c.trust == TrustState::KeyChanged)
            })
            .await,
            "bob should observe TrustState::KeyChanged after alice resets identity"
        );

        let acked = bob_contacts
            .acknowledge_key_change(&pair.bob_alice_id, TEST_NOW_MS + 2_000)
            .expect("bob acknowledges key change");
        assert_eq!(acked.trust, TrustState::Unverified);

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn nickname_syncs_as_contact_label_row() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

        // Join a second device to Alice's vault over loopback P2P.
        let invite = pair
            .alice
            .create_device_invite()
            .expect("create device invite");
        let alice_device_b = ArxiphVault::join_with_invite(
            tmp.path().join("alice-device-b.db"),
            invite.expose_secret(),
            VaultOpenOptions::new("alice-device-b")
                .allow_unprotected_for_tests()
                .with_profile(VaultProfile::Desktop)
                .with_privatebase_options(test_pb_options()),
        )
        .await
        .expect("join alice second device");

        let renamed = ContactsService::new(&pair.alice)
            .set_nickname(&pair.alice_bob_id, Some("Bestie"), TEST_NOW_MS + 1_000)
            .expect("alice sets nickname");
        assert_eq!(renamed.nickname.as_deref(), Some("Bestie"));
        assert_eq!(renamed.display_name(), "Bestie");

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                get_nickname(&alice_device_b, &pair.alice_bob_id)
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some("Bestie")
            })
            .await,
            "contact_labels nickname row must sync to second device"
        );
        assert_eq!(
            alice_device_b.privatebase().park_status().parked_count,
            0,
            "synced contact_labels change must not stay parked"
        );

        alice_device_b.close().await;
        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

#[test]
fn duplicate_delivery_id_collapses_in_inbox() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

        let mut cache = LookupCache::default();
        let share_svc = ShareService::new(&pair.alice);
        let outcome = share_svc
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Contact {
                        contact_id: pair.alice_bob_id.clone(),
                    },
                    subject: ShareSubject::NewSend {
                        request: Box::new(sample_login_send_request(
                            "Resent Credential",
                            "ops@example.com",
                            "Resend-Pass-123!",
                            None,
                        )),
                    },
                    message: Some("first copy".to_owned()),
                },
                &mut cache,
                TEST_NOW_MS,
            )
            .await
            .expect("initial share");
        let send_url = outcome
            .send
            .as_ref()
            .expect("created send carries url")
            .url
            .clone();

        let bob_inbox = InboxService::new(&pair.bob);
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                bob_inbox
                    .list()
                    .is_ok_and(|entries| entries.iter().any(|e| e.kind == InboxEntryKind::Send))
            })
            .await,
            "first delivery should arrive in bob's inbox"
        );

        // Resend the same delivery_id (`d`): Bob receives a second envelope, but Inbox collapses it.
        share_svc
            .resend(outcome.delivery.id, &send_url, TEST_NOW_MS + 2_000)
            .await
            .expect("resend delivery with same id");

        assert!(
            wait_until(WAIT_TIMEOUT, || {
                pair.bob
                    .privatebase()
                    .contacts()
                    .received_links()
                    .is_ok_and(|links| links.len() >= 2)
            })
            .await,
            "bob's underlying contact inbox should receive both envelopes"
        );

        let send_entries: Vec<_> = bob_inbox
            .list()
            .expect("bob inbox after resend")
            .into_iter()
            .filter(|e| e.kind == InboxEntryKind::Send)
            .collect();
        assert_eq!(
            send_entries.len(),
            1,
            "duplicate delivery_id envelopes must collapse to one inbox entry"
        );

        bob_inbox
            .dismiss(&send_entries[0].id)
            .expect("dismiss collapsed entry");
        assert!(bob_inbox.list().expect("inbox after dismiss").is_empty());
        assert!(
            pair.bob
                .privatebase()
                .contacts()
                .received_links()
                .expect("received_links after dismiss")
                .is_empty(),
            "dismiss must dismiss every envelope sharing the delivery id"
        );

        pair.alice.close().await;
        pair.bob.close().await;
        dir.shutdown().await;
    });
}

/// Owner report: a claimed handle stayed on "Publishing…" forever. Private Base returns
/// `published: false` from `claim` and flips it only in an owner self-monitor run, which its
/// scheduler first does ~24 h after unlock. `confirm_published` runs that check; the
/// `LiveSurface::Handles` watch fires when the flag lands so screens update without unlock.
#[test]
fn claimed_handle_publishes_after_directory_check_and_fires_handles_watch() {
    shared_runtime().block_on(async {
        let tmp = TempDir::new().expect("tempdir");
        let dir = start_directory().await;
        let sky = open_vault(tmp.path(), "sky").await;
        configure_contacts(&sky, setup_for(&dir, "user-sky")).expect("configure sky");
        let handles = HandleService::new(&sky);

        // Never checked: the wallet is empty and nothing says "checked".
        let before = handles.directory_status().expect("status");
        assert_eq!(before.last_check_unix_secs, None);

        let claimed = handles.claim("sky", TEST_NOW_MS).await.expect("claim");
        assert!(!claimed.published, "claim returns published=false");
        assert!(!handles.mine().expect("mine").expect("handle").published);

        let fired = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fired_in = std::sync::Arc::clone(&fired);
        let watch = sky
            .watch_surface(arxiph_store::LiveSurface::Handles)
            .expect("handles watch");
        let _guard = watch.on_event(move |event| {
            if matches!(event, privatebase::WatchEvent::Rows(_)) {
                fired_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        assert!(
            wait_until(WAIT_TIMEOUT, || fired
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1)
            .await,
            "initial handles snapshot"
        );
        let initial = fired.load(std::sync::atomic::Ordering::SeqCst);

        dir.publish_epoch().await.expect("publish epoch");
        let (mine, status) = handles.confirm_published().await.expect("confirm");
        assert!(
            mine.expect("handle kept").published,
            "published after the check"
        );
        assert!(status.last_check_unix_secs.is_some(), "check recorded");
        assert!(
            wait_until(WAIT_TIMEOUT, || {
                fired.load(std::sync::atomic::Ordering::SeqCst) > initial
            })
            .await,
            "handles watch fires when publication lands"
        );

        // Already published: no further network check needed, state unchanged.
        let (again, _) = handles.confirm_published().await.expect("confirm again");
        assert!(again.expect("handle").published);
        sky.close().await;
    });
}
