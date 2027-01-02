// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Offline unit and persistence tests for `arxiph-store::contacts` (§14, lane H-05).
//!
//! Uses `privatebase::QuickstartKeystore::InMemoryTest` exclusively and never contacts any
//! remote server.

#![cfg(feature = "full")]
#![forbid(unsafe_code)]

mod contacts_support;

use std::sync::Arc;

use arxiph_core::handles::{
    HandleInputError, MSG_AGENT_ADDRESS_NOT_CLAIMABLE, MSG_AGENT_SUFFIX_RESERVED, MSG_EMPTY,
};
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::errors::{
    is_auth_required, is_directory_unavailable, is_key_changed, user_message, validation,
};
use arxiph_store::contacts::schema::{
    all_nicknames, delete_label, ensure_schema, get_delivery, get_nickname, insert_delivery,
    list_deliveries, put_nickname, update_delivery_state,
};
use arxiph_store::contacts::{
    AccountService, CONTACT_DELIVERIES_TABLE, CONTACT_LABELS_TABLE, ContactsAuth, ContactsService,
    ContactsSetup, DeliveryRecord, DeliveryRecordKind, DeliveryState, HandleCheck, HandleService,
    InboxService, NICKNAME_MAX_CHARS, ShareRecipient, ShareService, ShareSubject,
    ShareToContactRequest, configure_contacts, parse_contact_id,
};
use arxiph_store::{
    DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, StoreError, VaultRole,
};
use privatebase::QueryRowExt as _;
use tempfile::TempDir;
use uuid::Uuid;

use contacts_support::{
    SignedOutBearer, TEST_NOW_MS, open_vault, sample_login_send_request, start_directory,
};

fn offline_setup_no_auth() -> ContactsSetup {
    ContactsSetup {
        app_id_hex: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
        publishable_key: DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY.to_owned(),
        handles_base_url: Some("http://127.0.0.1:1".to_owned()),
        auth: ContactsAuth::None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schema_creates_tables_idempotently() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "schema").await;
    let pb = vault.privatebase();

    // `initialize_schema` ran on open; calling `ensure_schema` repeatedly must be a no-op.
    ensure_schema(pb).expect("first explicit ensure_schema");
    ensure_schema(pb).expect("second explicit ensure_schema");

    for table in [
        CONTACT_LABELS_TABLE,
        CONTACT_DELIVERIES_TABLE,
        "_arxiph_dismissed_offers",
    ] {
        let res = pb
            .query(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
            )
            .expect("query sqlite_master table");
        assert_eq!(
            res.rows.first().and_then(|row| row.as_str(0)),
            Some(table),
            "expected table {table} to exist"
        );
    }

    let idx = pb
        .query(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'contact_deliveries_created_idx'",
            (),
        )
        .expect("query sqlite_master index");
    assert_eq!(
        idx.rows.first().and_then(|row| row.as_str(0)),
        Some("contact_deliveries_created_idx")
    );

    let synced: Vec<String> = pb
        .list_synced_tables()
        .expect("list synced tables")
        .into_iter()
        .map(|info| info.table_name)
        .collect();
    assert!(synced.iter().any(|name| name == CONTACT_LABELS_TABLE));
    assert!(synced.iter().any(|name| name == CONTACT_DELIVERIES_TABLE));
    assert!(
        !synced.iter().any(|name| name == "_arxiph_dismissed_offers"),
        "local dismissed-offers table must never be synced"
    );

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nickname_put_get_clear_and_length_limit() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "nicknames").await;
    configure_contacts(&vault, offline_setup_no_auth()).expect("configure contacts");

    let cid = "51515151515151515151515151515101";
    assert_eq!(get_nickname(&vault, cid).expect("initial nickname"), None);

    put_nickname(&vault, cid, Some("Alice"), TEST_NOW_MS).expect("put nickname");
    assert_eq!(
        get_nickname(&vault, cid).expect("read nickname").as_deref(),
        Some("Alice")
    );
    let all = all_nicknames(&vault).expect("all nicknames");
    assert_eq!(all.get(cid).map(String::as_str), Some("Alice"));

    // Updating overwrites cleanly; a 64-character nickname is within the limit.
    let exact_limit = "a".repeat(NICKNAME_MAX_CHARS);
    put_nickname(&vault, cid, Some(&exact_limit), TEST_NOW_MS + 1_000)
        .expect("put 64-char nickname");
    assert_eq!(
        get_nickname(&vault, cid)
            .expect("read 64-char nickname")
            .as_deref(),
        Some(exact_limit.as_str())
    );

    // Clearing with empty string or None deletes the label row.
    put_nickname(&vault, cid, Some(""), TEST_NOW_MS + 2_000).expect("clear with empty");
    assert_eq!(get_nickname(&vault, cid).expect("after empty clear"), None);

    put_nickname(&vault, cid, Some("Alice"), TEST_NOW_MS + 3_000).expect("re-insert nickname");
    put_nickname(&vault, cid, None, TEST_NOW_MS + 4_000).expect("clear with None");
    assert_eq!(get_nickname(&vault, cid).expect("after None clear"), None);

    put_nickname(&vault, cid, Some("Alice"), TEST_NOW_MS + 5_000).expect("re-insert before delete");
    delete_label(&vault, cid).expect("delete label");
    assert_eq!(get_nickname(&vault, cid).expect("after delete_label"), None);

    // Nicknames longer than 64 characters are rejected with a Validation error.
    assert_eq!(NICKNAME_MAX_CHARS, 64);
    let too_long = "x".repeat(NICKNAME_MAX_CHARS + 1);
    let err = ContactsService::new(&vault)
        .set_nickname(cid, Some(&too_long), TEST_NOW_MS + 6_000)
        .expect_err("65-char nickname must be rejected");
    match err {
        StoreError::Validation(msg) => {
            assert_eq!(msg, "Nicknames can be up to 64 characters.");
        }
        other => panic!("expected Validation error for overlong nickname, got {other:?}"),
    }

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deliveries_insert_list_update_newest_first() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "deliveries").await;

    let cid = "51515151515151515151515151515102";
    let d1 = DeliveryRecord {
        id: Uuid::now_v7(),
        contact_id: cid.to_owned(),
        kind: DeliveryRecordKind::Item,
        for_agent: false,
        title: "First Secret Login".to_owned(),
        state: DeliveryState::Sent,
        send_id: Some(Uuid::now_v7()),
        request_id: None,
        share_id: None,
        created_at_ms: TEST_NOW_MS,
        updated_at_ms: TEST_NOW_MS,
    };
    let d2 = DeliveryRecord {
        id: Uuid::now_v7(),
        contact_id: cid.to_owned(),
        kind: DeliveryRecordKind::Request,
        for_agent: false,
        title: "Second Secret Request".to_owned(),
        state: DeliveryState::QueuedUntilAccepted,
        send_id: None,
        request_id: Some(Uuid::now_v7()),
        share_id: None,
        created_at_ms: TEST_NOW_MS + 1_000,
        updated_at_ms: TEST_NOW_MS + 1_000,
    };
    let d3 = DeliveryRecord {
        id: Uuid::now_v7(),
        contact_id: cid.to_owned(),
        kind: DeliveryRecordKind::VaultInvite,
        for_agent: false,
        title: "Third Shared Vault".to_owned(),
        state: DeliveryState::Sent,
        send_id: None,
        request_id: None,
        share_id: Some(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        ),
        created_at_ms: TEST_NOW_MS + 2_000,
        updated_at_ms: TEST_NOW_MS + 2_000,
    };

    // Debug must redact contact_id and title (§0 rule 6, §11.3.1).
    let dbg = format!("{d1:?}");
    assert!(!dbg.contains(cid));
    assert!(!dbg.contains("First Secret Login"));

    insert_delivery(&vault, &d1).expect("insert d1");
    insert_delivery(&vault, &d2).expect("insert d2");
    insert_delivery(&vault, &d3).expect("insert d3");

    let all = list_deliveries(&vault, 10).expect("list all deliveries");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, d3.id);
    assert_eq!(all[1].id, d2.id);
    assert_eq!(all[2].id, d1.id);

    let limited = list_deliveries(&vault, 2).expect("list top 2 deliveries");
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].id, d3.id);
    assert_eq!(limited[1].id, d2.id);

    update_delivery_state(&vault, d2.id, DeliveryState::Sent, TEST_NOW_MS + 5_000)
        .expect("update d2 state");
    let reloaded = get_delivery(&vault, d2.id).expect("reload d2");
    assert_eq!(reloaded.state, DeliveryState::Sent);
    assert_eq!(reloaded.updated_at_ms, TEST_NOW_MS + 5_000);

    let missing = get_delivery(&vault, Uuid::nil()).expect_err("missing delivery must fail");
    assert!(matches!(
        missing,
        StoreError::NotFound {
            kind: "delivery",
            ..
        }
    ));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_lookup_returns_auth_required_message() {
    let tmp = TempDir::new().expect("tempdir");
    let dir = start_directory().await;
    let vault = open_vault(tmp.path(), "signed-out").await;

    let base_url = dir.base_url().to_owned();
    configure_contacts(
        &vault,
        ContactsSetup {
            app_id_hex: hex::encode(dir.app_id()),
            publishable_key: dir.publishable_key().to_owned(),
            handles_base_url: Some(base_url.clone()),
            auth: ContactsAuth::External {
                auth_base_url: base_url,
                provider: Arc::new(SignedOutBearer),
            },
        },
    )
    .expect("configure signed-out contacts");

    let status = AccountService::new(&vault)
        .status()
        .await
        .expect("account status");
    assert!(status.configured);
    assert!(!status.signed_in);

    let mut cache = LookupCache::default();
    let err = ContactsService::new(&vault)
        .lookup_handle("@alice", &mut cache)
        .await
        .expect_err("lookup without sign-in must fail with E6211");
    assert!(
        is_auth_required(&err),
        "expected E6211 auth-required error, got {err:?}"
    );
    assert_eq!(
        user_message(&err),
        "Sign in to Private Base to use handles."
    );

    vault.close().await;
    dir.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_refuses_agent_suffix_before_network() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "agent-suffix").await;
    configure_contacts(&vault, offline_setup_no_auth()).expect("configure contacts");

    let svc = HandleService::new(&vault);

    let err_dash = svc
        .claim("@sky-agent", TEST_NOW_MS)
        .await
        .expect_err("-agent address must be refused before network");
    match err_dash {
        StoreError::Validation(msg) => assert_eq!(msg, MSG_AGENT_ADDRESS_NOT_CLAIMABLE),
        other => panic!("expected MSG_AGENT_ADDRESS_NOT_CLAIMABLE, got {other:?}"),
    }

    let err_underscore = svc
        .claim("sky_agent", TEST_NOW_MS)
        .await
        .expect_err("_agent suffix must be refused before network");
    match err_underscore {
        StoreError::Validation(msg) => assert_eq!(msg, MSG_AGENT_SUFFIX_RESERVED),
        other => panic!("expected MSG_AGENT_SUFFIX_RESERVED, got {other:?}"),
    }

    let check_dash = svc.check("@sky-agent").await.expect("check -agent offline");
    assert_eq!(
        check_dash,
        HandleCheck::Invalid {
            message: MSG_AGENT_ADDRESS_NOT_CLAIMABLE.to_owned(),
        }
    );

    let check_underscore = svc.check("sky_agent").await.expect("check _agent offline");
    assert_eq!(
        check_underscore,
        HandleCheck::Invalid {
            message: MSG_AGENT_SUFFIX_RESERVED.to_owned(),
        }
    );

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configure_contacts_is_idempotent() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "idempotent").await;

    configure_contacts(&vault, offline_setup_no_auth()).expect("first configure_contacts");
    configure_contacts(&vault, offline_setup_no_auth()).expect("second configure_contacts");

    assert!(
        ContactsService::new(&vault)
            .list()
            .expect("list")
            .is_empty()
    );
    assert!(HandleService::new(&vault).mine().expect("mine").is_none());

    vault.close().await;
}

/// Owner report 2027-01-02: a contacts refresh that reached `pb.handles()` before the unlock's
/// attach made Private Base build the engines without hosted auth, so the attach's
/// `handles().configure()` failed with `E1000` on that unlock and every later one. Engine access
/// is refused until the attach, the attach configures handles exactly once, and the `E1000` is
/// never presented as a sign-in problem.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engines_refused_before_attach_and_handles_configured_once() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "attach-once").await;

    for err in [
        HandleService::new(&vault)
            .mine()
            .expect_err("mine before attach"),
        ContactsService::new(&vault)
            .list()
            .expect_err("contacts before attach"),
        InboxService::new(&vault)
            .list()
            .expect_err("inbox before attach"),
    ] {
        assert!(
            matches!(err, StoreError::ContactsNotAttached),
            "engine access before the attach must be refused, got {err:?}"
        );
        assert_ne!(
            user_message(&err),
            "Sign in to Private Base to use handles."
        );
    }

    for _ in 0..3 {
        configure_contacts(&vault, offline_setup_no_auth()).expect("attach (repeatable)");
    }
    assert!(HandleService::new(&vault).mine().expect("mine").is_none());
    assert!(
        ContactsService::new(&vault)
            .list()
            .expect("list")
            .is_empty()
    );

    // The attach already used the handle's single configure: a second one is Private Base's
    // E1000, which must map to neither the sign-in message nor "auth required".
    let err = StoreError::from_privatebase(
        vault
            .privatebase()
            .handles()
            .configure(privatebase::HandlesConfig::default())
            .expect_err("handles configured exactly once by the attach"),
    );
    assert_eq!(err.privatebase_code(), Some(1000), "{err:?}");
    assert!(!is_auth_required(&err));
    assert_eq!(user_message(&err), "Something went wrong. Try again.");

    vault.close().await;
}

#[test]
fn user_message_maps_every_handles_code() {
    let cases: &[(u32, &str)] = &[
        (6200, "Handles aren't available right now."),
        (
            6201,
            "That handle isn't valid. Use 3–32 lowercase letters, numbers or single underscores, starting with a letter.",
        ),
        (6202, "That handle is taken. Try another."),
        (6203, "That handle isn't available. Try another."),
        (6204, "You don't have a handle yet."),
        (
            6205,
            "No one has that handle. Check the spelling, or ask them for their contact link.",
        ),
        (6206, "That took too long. Try claiming the handle again."),
        (6207, "You already have a handle. Change it instead."),
        (
            6208,
            "You've changed your handle too often. Try again later.",
        ),
        (6209, "Too many tries. Wait a moment and try again."),
        (6210, "You've reached today's limit. Try again tomorrow."),
        (6211, "Sign in to Private Base to use handles."),
        (1000, "Something went wrong. Try again."),
        (
            6212,
            "Can't reach the handle directory. Your contacts and vault still work. Try again later.",
        ),
        (
            6213,
            "The directory sent an answer Arxiph couldn't verify, so it wasn't used.",
        ),
        (
            6214,
            "The handle directory gave inconsistent answers. New lookups are paused; your contacts still work.",
        ),
        (
            6215,
            "Your handle was changed from outside your devices. Review it in Settings › Account.",
        ),
        (6216, "That contact no longer exists."),
        (6217, "They haven't accepted your request yet."),
        (6218, "You blocked this contact. Unblock them first."),
        (
            6219,
            "This contact's security code changed. Review it before sharing.",
        ),
        (6220, "That message or link can't be sent."),
        (
            6221,
            "You have too many requests waiting. Wait for answers first.",
        ),
        (6222, "That contact link isn't valid. Ask for a new one."),
        (6223, "That contact link was turned off. Ask for a new one."),
        (6224, "Something went wrong. Try again."),
        (6225, "Your handle was suspended."),
        (6226, "Something went wrong. Try again."),
        (6227, "That link is for a different app."),
        (9999, "Something went wrong. Try again."),
    ];

    for &(code, expected) in cases {
        let err = StoreError::PrivateBase {
            code,
            message: "internal diagnostic".to_owned(),
        };
        assert_eq!(user_message(&err), expected, "code E{code}");
        assert_eq!(is_auth_required(&err), code == 6211, "auth pred E{code}");
        assert_eq!(
            is_directory_unavailable(&err),
            code == 6212,
            "dir pred E{code}"
        );
        assert_eq!(
            is_key_changed(&err),
            code == 6219,
            "key-changed pred E{code}"
        );
    }

    assert_eq!(
        user_message(&StoreError::Locked),
        "Unlock your vault first."
    );
    assert!(arxiph_store::contacts::is_owner_changed(
        &StoreError::ContactOwnerChanged
    ));
    assert_eq!(
        user_message(&StoreError::ContactOwnerChanged),
        "That handle now belongs to someone else. Verify their security code in Contacts before connecting or sharing."
    );
    let val_err = validation(HandleInputError::Empty);
    assert_eq!(user_message(&val_err), MSG_EMPTY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contacts_list_empty_without_directory() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "empty-offline").await;
    configure_contacts(&vault, offline_setup_no_auth()).expect("configure contacts");

    let contacts = ContactsService::new(&vault);
    assert!(contacts.list().expect("list").is_empty());
    assert!(contacts.requests().expect("requests").is_empty());
    assert!(InboxService::new(&vault).list().expect("inbox").is_empty());
    assert!(
        ShareService::new(&vault)
            .deliveries(20)
            .expect("deliveries")
            .is_empty()
    );

    let handles = HandleService::new(&vault);
    assert!(handles.mine().expect("mine").is_none());
    assert!(handles.agent_address().expect("agent_address").is_none());
    let dir_status = handles.directory_status().expect("directory_status");
    assert!(dir_status.alarm.is_none());

    let account = AccountService::new(&vault)
        .status()
        .await
        .expect("unconfigured account status");
    assert!(!account.configured);
    assert!(!account.signed_in);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_to_unknown_contact_is_not_found() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "unknown-contact").await;
    configure_contacts(&vault, offline_setup_no_auth()).expect("configure contacts");

    let missing_id = "ffffffffffffffffffffffffffffffff";
    assert!(matches!(
        parse_contact_id("not-hex"),
        Err(StoreError::NotFound {
            kind: "contact",
            ..
        })
    ));
    assert!(matches!(
        ContactsService::new(&vault).get(missing_id),
        Err(StoreError::NotFound {
            kind: "contact",
            ..
        })
    ));
    assert!(matches!(
        ContactsService::new(&vault).resolve_ref("nobody"),
        Err(StoreError::NotFound {
            kind: "contact",
            ..
        })
    ));

    let mut cache = LookupCache::default();
    let req = ShareToContactRequest {
        recipient: ShareRecipient::Contact {
            contact_id: missing_id.to_owned(),
        },
        subject: ShareSubject::NewSend {
            request: Box::new(sample_login_send_request(
                "Orphan Send",
                "user@example.com",
                "hunter2",
                None,
            )),
        },
        message: None,
    };
    let err = ShareService::new(&vault)
        .share(req, &mut cache, TEST_NOW_MS)
        .await
        .expect_err("sharing to an unknown contact must fail");
    assert!(
        matches!(
            err,
            StoreError::NotFound {
                kind: "contact",
                ..
            }
        ) || err.privatebase_code() == Some(6216),
        "expected NotFound(contact) or E6216, got {err:?}"
    );

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_vault_to_agent_address_refused() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_vault(tmp.path(), "agent-vault-refused").await;
    configure_contacts(&vault, offline_setup_no_auth()).expect("configure contacts");

    let mut cache = LookupCache::default();
    let req = ShareToContactRequest {
        recipient: ShareRecipient::Handle {
            input: "@sky-agent".to_owned(),
        },
        subject: ShareSubject::SharedVault {
            share_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            name: "Engineering".to_owned(),
            role: VaultRole::Editor,
        },
        message: None,
    };
    let err = ShareService::new(&vault)
        .share(req, &mut cache, TEST_NOW_MS)
        .await
        .expect_err("shared vault invite to agent address must be refused");
    match err {
        StoreError::Validation(msg) => {
            assert_eq!(
                msg,
                "Agents can't join shared vaults. Share a single item with @sky-agent instead."
            );
        }
        other => panic!("expected Validation refusal for agent vault share, got {other:?}"),
    }

    vault.close().await;
}
