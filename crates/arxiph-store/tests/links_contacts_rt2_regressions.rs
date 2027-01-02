// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Red-team round 2 regression tests for R8 (contact-delivered link SSRF) and R9 (silent
//! auto-connect and secret delivery on handle `OwnerChanged`).

#![cfg(feature = "full")]
#![forbid(unsafe_code)]

mod contacts_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arxiph_store::StoreError;
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::types::parse_contact_id;
use arxiph_store::contacts::{
    ContactStatus, ContactsService, HandleService, InboxService, LookupStatus, ShareRecipient,
    ShareService, ShareSubject, ShareToContactRequest, configure_contacts,
};
use arxiph_store::link_fetch::{SafeLinkFetch, validate_untrusted_link_url};
use link_core::{
    LINK_WIRE_VERSION_V1, LinkFetch as _, LinkFragmentV1, LinkHint, LinkIntakePost as _,
    LinkRequest, LinkRequestEnvelope, RelayHint, StoreHint, encode_link_url,
};
use tempfile::TempDir;

use contacts_support::{
    TEST_NOW_MS, WAIT_TIMEOUT, connect_pair, open_vault, sample_login_send_request, setup_for,
    start_directory, wait_until,
};

/// Copy `from`'s post-release `_privatebase_handle_state` row (no active handle, one expired hold
/// carrying the release binding hash) into `to`, so `to`'s claim chains to the release binding.
fn seed_released_handle_state(from: &arxiph_store::ArxiphVault, to: &arxiph_store::ArxiphVault) {
    use privatebase::QueryRowExt as _;

    let rows = from
        .privatebase()
        .query(
            "SELECT app_id, state_blob, updated_at_unix_secs FROM _privatebase_handle_state",
            (),
        )
        .expect("read released handle state");
    let row = rows.rows.first().expect("released handle state row");
    let app_id = row.as_bytes(0).expect("app_id").to_vec();
    let state_blob = row.as_bytes(1).expect("state_blob").to_vec();
    let updated_at = row.as_i64(2).expect("updated_at_unix_secs");
    to.privatebase()
        .execute(
            "INSERT OR REPLACE INTO _privatebase_handle_state \
             (app_id, state_blob, updated_at_unix_secs) VALUES (?1, ?2, ?3)",
            (app_id, state_blob, updated_at),
        )
        .expect("seed handle state");
}

fn build_crafted_link(hints: Vec<LinkHint>) -> String {
    let raw_hints = hints
        .into_iter()
        .map(|h| h.to_raw().expect("encode raw hint"))
        .collect();
    let frag = LinkFragmentV1 {
        secret: [0x42; 32],
        link_fpr: [0x24; 16],
        flags: 0,
        expires_min: 0,
        hints: raw_hints,
    };
    encode_link_url("https://link.arxiph.com/s/", &frag).expect("encode crafted link")
}

fn dummy_envelope() -> LinkRequestEnvelope {
    LinkRequestEnvelope {
        version: LINK_WIRE_VERSION_V1,
        locator: [0x11; 16],
        sent_at_ms: TEST_NOW_MS,
        nonce: [0x22; 16],
        request: LinkRequest::Open,
        proof: [0x33; 32],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_contact_delivered_ssrf_links_blocked_before_network_io() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = start_directory().await;
    let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

    // Bind a local sentinel listener on loopback; any outbound SSRF connection flips `hit`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback sentinel");
    let sentinel_addr = listener.local_addr().expect("sentinel addr");
    let hit = Arc::new(AtomicBool::new(false));
    let hit_task = Arc::clone(&hit);
    let accept_task = tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            hit_task.store(true, Ordering::SeqCst);
        }
    });

    let bob_pb_id = parse_contact_id(&pair.alice_bob_id).expect("parse bob contact id");
    let malicious_links = [
        build_crafted_link(vec![LinkHint::Lan(sentinel_addr)]),
        build_crafted_link(vec![LinkHint::Lan(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
        ))]),
        build_crafted_link(vec![LinkHint::Store(StoreHint {
            base_url: format!("http://{sentinel_addr}/l/v1"),
        })]),
        build_crafted_link(vec![LinkHint::Store(StoreHint {
            base_url: "https://169.254.169.254/latest/meta-data".to_owned(),
        })]),
        build_crafted_link(vec![LinkHint::Relay(RelayHint {
            ws_url: format!("ws://{sentinel_addr}/v1"),
            inbox: [0x55; 16],
        })]),
        build_crafted_link(vec![LinkHint::Lan(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            80,
        ))]),
    ];

    for (idx, url) in malicious_links.iter().enumerate() {
        pair.alice
            .privatebase()
            .contacts()
            .send_link(&bob_pb_id, url, Some(&format!("ssrf-{idx}")))
            .await
            .expect("alice delivers crafted link");
    }

    // Production strict InboxService (NO allow_loopback_for_tests).
    let bob_inbox = InboxService::new(&pair.bob);
    assert!(
        wait_until(WAIT_TIMEOUT, || {
            bob_inbox
                .list()
                .is_ok_and(|entries| entries.len() >= malicious_links.len())
        })
        .await,
        "bob should receive all crafted links in inbox"
    );

    let entries = bob_inbox.list().expect("bob inbox entries");
    assert_eq!(entries.len(), malicious_links.len());

    for entry in &entries {
        let preview_err = bob_inbox
            .preview(&entry.id, None)
            .await
            .expect_err("SSRF link preview must fail closed");
        assert!(
            matches!(preview_err, StoreError::Validation(_)),
            "expected Validation on SSRF preview, got {preview_err:?}"
        );

        let save_err = bob_inbox
            .save_to_vault(&entry.id, None, None, TEST_NOW_MS + 1_000)
            .await
            .expect_err("SSRF link save_to_vault must fail closed");
        assert!(
            matches!(save_err, StoreError::Validation(_)),
            "expected Validation on SSRF save_to_vault, got {save_err:?}"
        );

        let url_err = bob_inbox
            .link_url(&entry.id)
            .expect_err("SSRF link_url must fail closed");
        assert!(
            matches!(url_err, StoreError::Validation(_)),
            "expected Validation on SSRF link_url, got {url_err:?}"
        );
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !hit.load(Ordering::SeqCst),
        "loopback sentinel listener must never receive any connection from SSRF link hints"
    );

    accept_task.abort();
    pair.alice.close().await;
    pair.bob.close().await;
    dir.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_safe_link_fetch_blocks_lan_plaintext_private_and_traversal() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback sentinel");
    let sentinel_addr = listener.local_addr().expect("sentinel addr");
    let hit = Arc::new(AtomicBool::new(false));
    let hit_task = Arc::clone(&hit);
    let accept_task = tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            hit_task.store(true, Ordering::SeqCst);
        }
    });

    let fetch = SafeLinkFetch::new(Duration::from_secs(2)).expect("build SafeLinkFetch");
    let env = dummy_envelope();

    // SafeLinkFetch must never dial LAN hints or plaintext/local relays.
    assert!(
        fetch
            .device_request(&[LinkHint::Lan(sentinel_addr)], &env)
            .await
            .is_err()
    );
    assert!(
        fetch
            .device_request(
                &[LinkHint::Relay(RelayHint {
                    ws_url: format!("ws://{sentinel_addr}/v1"),
                    inbox: [0x11; 16],
                })],
                &env,
            )
            .await
            .is_err()
    );
    assert!(
        fetch
            .device_request(
                &[LinkHint::Relay(RelayHint {
                    ws_url: "wss://localhost:8443/v1".to_owned(),
                    inbox: [0x11; 16],
                })],
                &env,
            )
            .await
            .is_err()
    );

    // SafeLinkFetch must reject plaintext, loopback, private, metadata, and traversal store ops.
    let bad_bases = [
        format!("http://{sentinel_addr}/l/v1"),
        format!("https://{sentinel_addr}/l/v1"),
        "https://169.254.169.254/latest/meta-data".to_owned(),
        "https://10.0.0.1/l/v1".to_owned(),
        "https://[::1]/l/v1".to_owned(),
        "https://localhost/l/v1".to_owned(),
    ];
    for base in &bad_bases {
        assert!(fetch.store_get(base, "abc/m").await.is_err());
        assert!(fetch.store_request(base, &env).await.is_err());
        assert!(
            fetch
                .store_post(base, "abc/s", vec![1, 2, 3])
                .await
                .is_err()
        );
    }
    assert!(
        fetch
            .store_get("https://store.example.com/l/v1", "../secret")
            .await
            .is_err()
    );

    // Legitimate multi-hint sender link carrying an RFC 1918 LAN hint alongside a public wss://
    // relay must still pass URL validation (SafeLinkFetch simply ignores the LAN hint).
    let legit_multi_hint = build_crafted_link(vec![
        LinkHint::Lan(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            47474,
        )),
        LinkHint::Relay(RelayHint {
            ws_url: "wss://relay.privatebase.io/v1".to_owned(),
            inbox: [0x77; 16],
        }),
    ]);
    assert!(validate_untrusted_link_url(&legit_multi_hint).is_ok());

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !hit.load(Ordering::SeqCst),
        "SafeLinkFetch must never touch loopback sentinel"
    );
    accept_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_open_contact_link_rejects_plaintext_and_private_host() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = start_directory().await;
    let alice = open_vault(tmp.path(), "alice-cl").await;
    configure_contacts(&alice, setup_for(&dir, "user-alice-cl")).expect("configure alice");

    let contacts = ContactsService::new(&alice);
    let mut cache = LookupCache::default();
    for bad in [
        "http://127.0.0.1/c/#abcd",
        "https://127.0.0.1/c/#abcd",
        "https://169.254.169.254/c/#abcd",
        "https://localhost/c/#abcd",
        "file:///etc/passwd",
    ] {
        let err = contacts
            .open_contact_link(bad, &mut cache)
            .await
            .expect_err("invalid or SSRF contact link must fail closed");
        assert!(
            matches!(err, StoreError::Validation(_)),
            "expected Validation for {bad}, got {err:?}"
        );
    }

    alice.close().await;
    dir.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r9_handle_takeover_blocks_silent_autoconnect_and_secret_delivery() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = start_directory().await;
    let pair = connect_pair(tmp.path(), &dir, "alice", "bob").await;

    // Bob releases @bob, 30-day hold expires, and attacker Carol claims @bob.
    HandleService::new(&pair.bob)
        .release(TEST_NOW_MS + 1_000)
        .await
        .expect("bob releases @bob");
    dir.publish_epoch().await.expect("publish release epoch");
    dir.clock().advance_secs(31 * 86_400);

    let carol = open_vault(tmp.path(), "carol").await;
    configure_contacts(&carol, setup_for(&dir, "user-carol")).expect("configure carol");
    // The pinned Private Base engine only chains a claim to a label's published release binding
    // when the claimant's synced handle state holds that release (`claim_handle` starts a label
    // unknown to the account at prev_binding_hash = 0, which the directory refuses with
    // `non_genesis_prev_hash_zero`). An attacker's client can chain to the public release
    // binding; model that by seeding Carol's handle state with the released hold record.
    seed_released_handle_state(&pair.bob, &carol);
    HandleService::new(&carol)
        .claim("bob", TEST_NOW_MS + 2_000)
        .await
        .expect("carol claims @bob after hold expires");
    dir.publish_epoch().await.expect("publish carol epoch");

    let alice_contacts = ContactsService::new(&pair.alice);
    let carol_contacts = ContactsService::new(&carol);
    let mut cache = LookupCache::default();

    // 1. Lookup detects OwnerChanged; blind connect_lookup MUST fail closed.
    let first_lookup = alice_contacts
        .lookup_handle("@bob", &mut cache)
        .await
        .expect("lookup taken-over handle");
    assert_eq!(first_lookup.status, LookupStatus::OwnerChanged);

    let blind_connect = alice_contacts
        .connect_lookup(first_lookup.lookup_id, Some("hi"), &mut cache, TEST_NOW_MS)
        .await
        .expect_err("connect_lookup must refuse OwnerChanged");
    assert!(
        matches!(blind_connect, StoreError::ContactOwnerChanged),
        "expected ContactOwnerChanged, got {blind_connect:?}"
    );

    // 2. Subsequent ShareService::share to @bob MUST fail closed (even though Private Base
    //    cleared Bob's local handle label on the first lookup — no silent downgrade to `New`!).
    let share_svc = ShareService::new(&pair.alice);
    for attempt in 0..2 {
        let share_err = share_svc
            .share(
                ShareToContactRequest {
                    recipient: ShareRecipient::Handle {
                        input: "@bob".to_owned(),
                    },
                    subject: ShareSubject::NewSend {
                        request: Box::new(sample_login_send_request(
                            "Top Secret Prod Key",
                            "root",
                            "NeverDeliverToCarol!",
                            None,
                        )),
                    },
                    message: Some("rotating prod".to_owned()),
                },
                &mut cache,
                TEST_NOW_MS + 3_000 + attempt,
            )
            .await
            .expect_err("ShareService::share must refuse handle takeover");
        assert!(
            matches!(share_err, StoreError::ContactOwnerChanged),
            "attempt {attempt}: expected ContactOwnerChanged, got {share_err:?}"
        );
    }

    // 3. Verify Carol received ZERO connect requests and ZERO deliveries, and Alice did NOT
    //    silently create a contact for Carol.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        carol_contacts
            .requests()
            .expect("carol requests")
            .is_empty(),
        "carol must not receive any silent connect request on handle takeover"
    );
    assert!(
        InboxService::new(&carol)
            .list()
            .expect("carol inbox")
            .is_empty(),
        "carol must not receive any secret delivery on handle takeover"
    );
    assert_eq!(
        alice_contacts.list().expect("alice contacts").len(),
        1,
        "alice must still only have her original pinned contact Bob"
    );

    // 4. Re-lookup STILL reports OwnerChanged, rejects a wrong 60-digit security code, and
    //    connects ONLY after explicit confirmation of the new owner's 60-digit security code.
    let second_lookup = alice_contacts
        .lookup_handle("@bob", &mut cache)
        .await
        .expect("second lookup stays OwnerChanged");
    assert_eq!(second_lookup.status, LookupStatus::OwnerChanged);

    let wrong_code = "00000 ".repeat(12);
    let wrong_err = alice_contacts
        .connect_owner_changed_lookup(
            second_lookup.lookup_id,
            &wrong_code,
            Some("hi"),
            &mut cache,
            TEST_NOW_MS + 4_000,
        )
        .await
        .expect_err("wrong security code must be rejected");
    assert!(matches!(wrong_err, StoreError::Validation(_)));

    let connected = alice_contacts
        .connect_owner_changed_lookup(
            second_lookup.lookup_id,
            &second_lookup.security_code,
            Some("verified in person"),
            &mut cache,
            TEST_NOW_MS + 5_000,
        )
        .await
        .expect("explicitly verified owner-changed connect succeeds");
    assert_eq!(connected.status, ContactStatus::WaitingForThem);
    assert!(
        wait_until(WAIT_TIMEOUT, || {
            carol_contacts.requests().is_ok_and(|reqs| reqs.len() == 1)
        })
        .await,
        "carol should receive connect request only after explicit security-code confirmation"
    );

    pair.alice.close().await;
    pair.bob.close().await;
    carol.close().await;
    dir.shutdown().await;
}
