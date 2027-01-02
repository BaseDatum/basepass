// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Shared Vaults, RBAC (`Owner`/`Admin`/`Editor`/`Viewer`/`Custom`),
//! local write refusal for `Viewer`, AI agent-seat role guards, and member-cap enforcement (BP-21).

use std::sync::Arc;
use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::SecretString;
use arxiph_store::shared::{
    MAX_SHARED_VAULT_MEMBERS, PERSONAL_VAULT_DB_NAME, PERSONAL_VAULT_SHARE_REFUSAL,
    SHARED_VAULT_ALLOWED_TABLES, SHARED_VAULT_ITEM_TABLES, SharedVaultManager, VaultRole,
    create_shared_vault_with_id,
};
use arxiph_store::{ArxiphVault, ItemType, StoreError, VaultOpenOptions, VaultProfile, VaultStore};
use privatebase::roles::{Action, PermissionsChange, Role, Writers};
use privatebase::shares::{AcceptShareDestination, ShareOptions};
use privatebase::sync_engine::share::setup::{
    InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
    detach_share_runtime, run_live_claim_responder,
};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

const TEST_APP_ID: [u8; 16] = [0xB1; 16];

fn test_pb_options(key_slot: &str, db_name: &str) -> Options {
    Options::new()
        .database_name(db_name)
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback listen addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

fn configure_hub(vault: &ArxiphVault, hub: &Arc<InMemoryRendezvousHub>) {
    configure_share_setup(
        &vault.privatebase().database().expect("open database"),
        ShareSetupConfig {
            app_id: TEST_APP_ID,
            relay_hint: "relay://w3-share-rbac.local:4433".to_owned(),
            handshake_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(10),
            mailbox_transport: Some(Arc::clone(hub) as Arc<dyn ShareMailboxTransport>),
            ..ShareSetupConfig::default()
        },
    );
}

fn sample_login(
    vault: &ArxiphVault,
    seed: u8,
    title: &str,
    password: &str,
    now_ms: u64,
) -> VaultItem {
    let item_id = ItemId::new_v7(now_ms, [seed; 10]);
    VaultItem::new(
        ItemMetadata::new(item_id, vault.vault_id(), ItemType::Login, title, now_ms),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("team@example.com".to_owned()),
            password: Some(SecretString::from(password)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid login item")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_account_rbac_owner_editor_viewer_write_refusal_and_seat_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let hub = InMemoryRendezvousHub::new();
    let t0 = 1_767_052_800_000_u64;

    let alice = ArxiphVault::open(
        tmp.path().join("team-alice.db"),
        VaultOpenOptions::new("Engineering")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rbac-alice", "team_vault")),
    )
    .await
    .expect("open alice vault");
    let bob = ArxiphVault::open(
        tmp.path().join("team-bob.db"),
        VaultOpenOptions::new("Engineering")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rbac-bob", "team_vault")),
    )
    .await
    .expect("open bob vault");
    let carol = ArxiphVault::open(
        tmp.path().join("team-carol.db"),
        VaultOpenOptions::new("Engineering")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rbac-carol", "team_vault")),
    )
    .await
    .expect("open carol vault");

    configure_hub(&alice, &hub);
    configure_hub(&bob, &hub);
    configure_hub(&carol, &hub);

    // Seed an item on Alice's vault before sharing.
    let seed = sample_login(&alice, 0x11, "AWS Prod", "alice-secret-pw", t0);
    alice
        .put_item(&seed, t0)
        .await
        .expect("alice put seed item");

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let responder = tokio::spawn(run_live_claim_responder(
        alice.privatebase().database().expect("alice db"),
        cancel_rx,
    ));

    let alice_mgr = SharedVaultManager::new(&alice);
    let bob_mgr = SharedVaultManager::new(&bob);
    let carol_mgr = SharedVaultManager::new(&carol);

    // 1. Alice creates a roles-mode shared vault invite for Bob (Editor).
    let editor_invite = alice_mgr
        .create_shared_vault_invite(ShareOptions::role(Role::Editor))
        .await
        .expect("create shared vault invite");
    assert!(editor_invite.starts_with("privatebase://share/v1/"));

    let bob_info = bob_mgr
        .accept_shared_vault_invite(
            &editor_invite,
            AcceptShareDestination::database("team_vault"),
        )
        .await
        .expect("bob accepts editor invite");
    let share_id = bob_info.id.to_hex();

    // 2. Alice invites Carol as a read-only Viewer.
    let viewer_invite = alice_mgr
        .invite_member(&share_id, VaultRole::Viewer, Some("Carol"))
        .await
        .expect("invite carol as viewer");
    assert!(viewer_invite.starts_with("privatebase://share/v1/"));

    let carol_info = carol_mgr
        .accept_shared_vault_invite(
            &viewer_invite,
            AcceptShareDestination::database("team_vault"),
        )
        .await
        .expect("carol accepts viewer invite");
    assert_eq!(carol_info.id.to_hex(), share_id);

    let _ = cancel_tx.send(true);
    let _ = responder.await;

    // 3. Verify evaluated roles and member list.
    assert_eq!(
        alice_mgr.my_role(&share_id).expect("alice role"),
        VaultRole::Owner
    );
    assert_eq!(
        bob_mgr.my_role(&share_id).expect("bob role"),
        VaultRole::Editor
    );
    assert_eq!(
        carol_mgr.my_role(&share_id).expect("carol role"),
        VaultRole::Viewer
    );

    let members = alice_mgr.list_members(&share_id).expect("list members");
    assert_eq!(members.len(), 3);
    assert!(
        members
            .iter()
            .any(|m| m.is_local && m.role == VaultRole::Owner)
    );
    assert!(
        members
            .iter()
            .any(|m| !m.is_local && m.role == VaultRole::Editor)
    );
    assert!(
        members
            .iter()
            .any(|m| !m.is_local && m.role == VaultRole::Viewer)
    );

    // 4. Verify Private Base `can_perform` ACL matrix.
    assert!(
        alice_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("owner insert")
    );
    assert!(
        alice_mgr
            .can_perform(&share_id, Action::ManageMembers, "")
            .expect("owner manage")
    );
    assert!(
        bob_mgr
            .can_perform(&share_id, Action::Read, "vault_items")
            .expect("editor read")
    );
    assert!(
        bob_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("editor insert")
    );
    assert!(
        !bob_mgr
            .can_perform(&share_id, Action::Insert, "vault_meta")
            .expect("editor vault_meta"),
        "vault_meta must require Admin/Owner writes"
    );
    assert!(
        !bob_mgr
            .can_perform(&share_id, Action::ManageMembers, "")
            .expect("editor manage")
    );
    assert!(
        carol_mgr
            .can_perform(&share_id, Action::Read, "vault_items")
            .expect("viewer read")
    );
    assert!(
        !carol_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("viewer insert")
    );
    assert!(
        !carol_mgr
            .can_perform(&share_id, Action::Update, "vault_items")
            .expect("viewer update")
    );
    assert!(
        !carol_mgr
            .can_perform(&share_id, Action::Delete, "vault_items")
            .expect("viewer delete")
    );

    // 5. Verify local SQLite write enforcement: Editor write succeeds, Viewer write is refused (E6003).
    let bob_item = sample_login(&bob, 0x22, "Staging DB", "bob-editor-pw", t0 + 1_000);
    bob.put_item(&bob_item, t0 + 1_000)
        .await
        .expect("editor write to vault_items must succeed");

    let carol_item = sample_login(&carol, 0x33, "Unauthorized", "carol-viewer-pw", t0 + 2_000);
    let viewer_err = carol
        .put_item(&carol_item, t0 + 2_000)
        .await
        .expect_err("viewer write to vault_items must be refused");
    assert_eq!(
        viewer_err.privatebase_code(),
        Some(6003),
        "expected Private Base ShareReadOnly (E6003), got {viewer_err:?}"
    );

    // 6. Verify AI agent-seat management guard: Owner/Admin allowed, Editor/Viewer rejected.
    alice_mgr
        .ensure_can_manage_agent_seats(&share_id)
        .expect("owner may manage agent seats");
    assert!(matches!(
        bob_mgr.ensure_can_manage_agent_seats(&share_id),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        carol_mgr.ensure_can_manage_agent_seats(&share_id),
        Err(StoreError::Validation(_))
    ));

    // 7. Promote Bob to Admin and configure a custom item-table role via set_permissions.
    let bob_member_hex = members
        .iter()
        .find(|m| !m.is_local && m.role == VaultRole::Editor)
        .expect("bob member")
        .member_id_hex
        .clone();
    let promoted = alice_mgr
        .set_member_role(&share_id, &bob_member_hex, VaultRole::Admin)
        .await
        .expect("promote bob to admin");
    assert_eq!(promoted.role, VaultRole::Admin);

    let perms = alice_mgr
        .set_permissions(
            &share_id,
            PermissionsChange::default()
                .writers("folders", Writers::Admin)
                .define_role("tagger", ["tags", "item_tags"]),
        )
        .await
        .expect("set_permissions");
    assert_eq!(perms.writers.get("folders"), Some(&Writers::Admin));
    assert_eq!(perms.writers.get("vault_meta"), Some(&Writers::Owner));
    assert_eq!(
        perms.roles.get("tagger"),
        Some(&vec!["item_tags".to_owned(), "tags".to_owned()])
    );

    // Attempting to loosen vault_meta or grant rules on excluded tables must fail closed.
    assert!(matches!(
        alice_mgr
            .set_permissions(
                &share_id,
                PermissionsChange::default().writers("vault_meta", Writers::Admin),
            )
            .await,
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        alice_mgr
            .set_permissions(
                &share_id,
                PermissionsChange::default().define_role("auditor", ["activity_events"]),
            )
            .await,
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        alice_mgr
            .set_permissions(
                &share_id,
                PermissionsChange::default().writers("account_password_envelope", Writers::Editor),
            )
            .await,
        Err(StoreError::Validation(_))
    ));

    let summary = alice_mgr
        .summarize_shared_vault(&share_id, None)
        .expect("summarize shared vault");
    assert_eq!(summary.share_id, share_id);
    assert_eq!(summary.my_role, VaultRole::Owner);
    assert_eq!(summary.member_count, 3);
    assert_eq!(summary.key_version, 1);
    assert_eq!(MAX_SHARED_VAULT_MEMBERS, 50);

    detach_share_runtime(&alice.privatebase().database().expect("alice db"));
    detach_share_runtime(&bob.privatebase().database().expect("bob db"));
    detach_share_runtime(&carol.privatebase().database().expect("carol db"));
    carol.close().await;
    bob.close().await;
    alice.close().await;
}

#[test]
fn vault_role_reexports_and_member_cap_constants_match_frozen_contract() {
    assert_eq!(arxiph_store::MAX_SHARED_VAULT_MEMBERS, 50);
    assert_eq!(arxiph_store::PERSONAL_VAULT_DB_NAME, "personal.db");
    assert!(arxiph_store::VaultRole::Owner.can_write_items());
    assert!(arxiph_store::VaultRole::Owner.can_manage_agent_seats());
    assert!(arxiph_store::VaultRole::Admin.can_manage_agent_seats());
    assert!(!arxiph_store::VaultRole::Editor.can_manage_agent_seats());
    assert!(!arxiph_store::VaultRole::Viewer.can_write_items());
    assert!(!arxiph_store::VaultRole::Viewer.can_manage_agent_seats());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a1_share_scope_refuses_personal_vault_and_excludes_sensitive_tables() {
    let tmp = TempDir::new().expect("tempdir");
    let hub = InMemoryRendezvousHub::new();
    let t0 = 1_767_052_800_000_u64;

    // 1. Personal vault (by filename personal.db or logical name "personal") must never be shared.
    let personal_by_file = ArxiphVault::open(
        tmp.path().join(PERSONAL_VAULT_DB_NAME),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("a1-personal-file", "main")),
    )
    .await
    .expect("open personal.db");
    configure_hub(&personal_by_file, &hub);

    let personal_seed = sample_login(&personal_by_file, 0x01, "Personal Bank", "bank-secret", t0);
    personal_by_file
        .put_item(&personal_seed, t0)
        .await
        .expect("seed personal item");

    let personal_mgr = SharedVaultManager::new(&personal_by_file);
    let err_invite = personal_mgr
        .create_shared_vault_invite(ShareOptions::role(Role::Editor))
        .await
        .expect_err("personal.db must refuse create_shared_vault_invite");
    assert!(
        matches!(err_invite, StoreError::Validation(ref msg) if msg == PERSONAL_VAULT_SHARE_REFUSAL),
        "unexpected error: {err_invite:?}"
    );
    let err_with_id =
        create_shared_vault_with_id(&personal_by_file, ShareOptions::role(Role::Viewer))
            .await
            .expect_err("personal.db must refuse create_shared_vault_with_id");
    assert!(
        matches!(err_with_id, StoreError::Validation(ref msg) if msg == PERSONAL_VAULT_SHARE_REFUSAL),
        "unexpected error: {err_with_id:?}"
    );
    let err_accept = personal_mgr
        .accept_shared_vault_invite(
            "privatebase://share/v1/dummy",
            AcceptShareDestination::database("team_vault"),
        )
        .await
        .expect_err("personal.db must refuse accept_shared_vault_invite");
    assert!(
        matches!(err_accept, StoreError::Validation(ref msg) if msg == PERSONAL_VAULT_SHARE_REFUSAL),
        "unexpected error: {err_accept:?}"
    );
    assert!(
        personal_by_file
            .privatebase()
            .shares()
            .expect("shares")
            .is_empty(),
        "personal.db must have zero shares after refused attempts"
    );

    let personal_by_name = ArxiphVault::open(
        tmp.path().join("alias-primary.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("a1-personal-name", "personal")),
    )
    .await
    .expect("open personal-named vault");
    let err_name = create_shared_vault_with_id(&personal_by_name, ShareOptions::role(Role::Editor))
        .await
        .expect_err("database_name 'personal' must refuse sharing");
    assert!(matches!(
        err_name,
        StoreError::Validation(ref msg) if msg == PERSONAL_VAULT_SHARE_REFUSAL
    ));

    // 2. Dedicated shared vault exports ONLY the explicit 9-table allowlist with least-privilege Writers.
    let owner = ArxiphVault::open(
        tmp.path().join("team-scope-owner.db"),
        VaultOpenOptions::new("Team Scope")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("a1-scope-owner", "team_scope")),
    )
    .await
    .expect("open owner shared db");
    let editor = ArxiphVault::open(
        tmp.path().join("team-scope-editor.db"),
        VaultOpenOptions::new("Team Scope")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("a1-scope-editor", "team_scope")),
    )
    .await
    .expect("open editor shared db");
    let viewer = ArxiphVault::open(
        tmp.path().join("team-scope-viewer.db"),
        VaultOpenOptions::new("Team Scope")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("a1-scope-viewer", "team_scope")),
    )
    .await
    .expect("open viewer shared db");

    configure_hub(&owner, &hub);
    configure_hub(&editor, &hub);
    configure_hub(&viewer, &hub);

    // Caller attempts to weaken vault_meta or include forbidden tables must fail closed.
    let mut weak_meta = ShareOptions::role(Role::Editor);
    weak_meta
        .writers
        .insert("vault_meta".to_owned(), Writers::Admin);
    assert!(matches!(
        create_shared_vault_with_id(&owner, weak_meta).await,
        Err(StoreError::Validation(_))
    ));
    let mut forbidden_writer = ShareOptions::role(Role::Editor);
    forbidden_writer
        .writers
        .insert("account_password_envelope".to_owned(), Writers::Editor);
    assert!(matches!(
        create_shared_vault_with_id(&owner, forbidden_writer).await,
        Err(StoreError::Validation(_))
    ));

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let responder = tokio::spawn(run_live_claim_responder(
        owner.privatebase().database().expect("owner db"),
        cancel_rx,
    ));

    let owner_mgr = SharedVaultManager::new(&owner);
    let editor_mgr = SharedVaultManager::new(&editor);
    let viewer_mgr = SharedVaultManager::new(&viewer);

    let (share_id, editor_invite) =
        create_shared_vault_with_id(&owner, ShareOptions::role(Role::Editor))
            .await
            .expect("create allowlisted shared vault");

    // Accepting into a "personal" destination database name must fail closed.
    assert!(matches!(
        editor_mgr
            .accept_shared_vault_invite(
                arxiph_crypto::secret::ExposeSecret::expose_secret(&editor_invite),
                AcceptShareDestination::database("personal"),
            )
            .await,
        Err(StoreError::Validation(_))
    ));

    let editor_info = editor_mgr
        .accept_shared_vault_invite(
            arxiph_crypto::secret::ExposeSecret::expose_secret(&editor_invite),
            AcceptShareDestination::database("team_scope"),
        )
        .await
        .expect("editor accepts");
    assert_eq!(editor_info.id.to_hex(), share_id);

    let viewer_invite = owner_mgr
        .invite_member(&share_id, VaultRole::Viewer, Some("Viewer"))
        .await
        .expect("invite viewer");
    let _ = viewer_mgr
        .accept_shared_vault_invite(
            &viewer_invite,
            AcceptShareDestination::database("team_scope"),
        )
        .await
        .expect("viewer accepts");

    let _ = cancel_tx.send(true);
    let _ = responder.await;

    // Verify exact allowlisted schema tables and least-privilege Writers rules.
    let perms = owner
        .privatebase()
        .permissions(&share_id)
        .expect("share permissions");
    let mut expected_tables: Vec<String> = SHARED_VAULT_ALLOWED_TABLES
        .iter()
        .map(|t| (*t).to_owned())
        .collect();
    expected_tables.sort();
    assert_eq!(perms.tables, expected_tables);
    assert_eq!(perms.writers.get("vault_meta"), Some(&Writers::Owner));
    for &table in SHARED_VAULT_ITEM_TABLES {
        assert_eq!(perms.writers.get(table), Some(&Writers::Editor));
    }

    let excluded_tables = [
        "privatebase_request_links",
        "privatebase_link_submissions",
        "privatebase_links",
        "privatebase_link_members",
        "account_password_envelope",
        "emergency_access_grants",
        "travel_mode_policies",
        "activity_events",
        "sends",
        "send_payloads",
        "data_requests",
        "data_request_submissions",
        "contact_labels",
        "contact_deliveries",
    ];
    for table in excluded_tables {
        assert!(
            !perms.tables.iter().any(|t| t.eq_ignore_ascii_case(table)),
            "excluded table '{table}' must never appear in shared vault permissions"
        );
        for action in [Action::Read, Action::Insert, Action::Update, Action::Delete] {
            assert!(
                !owner_mgr
                    .can_perform(&share_id, action, table)
                    .expect("owner can"),
                "owner can_perform({action:?}, {table}) must fail closed"
            );
            assert!(
                !editor_mgr
                    .can_perform(&share_id, action, table)
                    .expect("editor can"),
                "editor can_perform({action:?}, {table}) must fail closed"
            );
            assert!(
                !viewer_mgr
                    .can_perform(&share_id, action, table)
                    .expect("viewer can"),
                "viewer can_perform({action:?}, {table}) must fail closed"
            );
        }
    }

    // Viewer reads allowed item tables only; Editor cannot write vault_meta.
    assert!(
        viewer_mgr
            .can_perform(&share_id, Action::Read, "vault_items")
            .expect("viewer read")
    );
    assert!(
        !viewer_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("viewer insert")
    );
    assert!(
        !viewer_mgr
            .can_perform(&share_id, Action::Update, "vault_meta")
            .expect("viewer meta")
    );
    assert!(
        editor_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("editor insert")
    );
    assert!(
        !editor_mgr
            .can_perform(&share_id, Action::Insert, "vault_meta")
            .expect("editor meta insert")
    );
    assert!(
        !editor_mgr
            .can_perform(&share_id, Action::Update, "vault_meta")
            .expect("editor meta update")
    );
    assert!(
        !editor_mgr
            .can_perform(&share_id, Action::Delete, "vault_meta")
            .expect("editor meta delete")
    );
    assert!(
        owner_mgr
            .can_perform(&share_id, Action::Update, "vault_meta")
            .expect("owner meta update")
    );

    detach_share_runtime(&owner.privatebase().database().expect("owner db"));
    detach_share_runtime(&editor.privatebase().database().expect("editor db"));
    detach_share_runtime(&viewer.privatebase().database().expect("viewer db"));
    detach_share_runtime(
        &personal_by_file
            .privatebase()
            .database()
            .expect("personal db"),
    );
    viewer.close().await;
    editor.close().await;
    owner.close().await;
    personal_by_name.close().await;
    personal_by_file.close().await;
}
