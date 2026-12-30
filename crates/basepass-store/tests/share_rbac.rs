// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Shared Vaults, RBAC (`Owner`/`Admin`/`Editor`/`Viewer`/`Custom`),
//! local write refusal for `Viewer`, AI agent-seat role guards, and member-cap enforcement (BP-21).

use std::sync::Arc;
use std::time::Duration;

use basepass_core::ids::ItemId;
use basepass_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use basepass_crypto::SecretString;
use basepass_store::shared::{MAX_SHARED_VAULT_MEMBERS, SharedVaultManager, VaultRole};
use basepass_store::{
    BasePassVault, ItemType, StoreError, VaultOpenOptions, VaultProfile, VaultStore,
};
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

fn configure_hub(vault: &BasePassVault, hub: &Arc<InMemoryRendezvousHub>) {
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
    vault: &BasePassVault,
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

    let alice = BasePassVault::open(
        tmp.path().join("team-alice.db"),
        VaultOpenOptions::new("Engineering")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rbac-alice", "team_vault")),
    )
    .await
    .expect("open alice vault");
    let bob = BasePassVault::open(
        tmp.path().join("team-bob.db"),
        VaultOpenOptions::new("Engineering")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rbac-bob", "team_vault")),
    )
    .await
    .expect("open bob vault");
    let carol = BasePassVault::open(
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

    // 7. Promote Bob to Admin and configure a custom auditor role via set_permissions.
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
                .define_role("auditor", ["activity_events"]),
        )
        .await
        .expect("set_permissions");
    assert_eq!(perms.writers.get("folders"), Some(&Writers::Admin));
    assert_eq!(
        perms.roles.get("auditor"),
        Some(&vec!["activity_events".to_owned()])
    );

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
    assert_eq!(basepass_store::MAX_SHARED_VAULT_MEMBERS, 50);
    assert_eq!(basepass_store::PERSONAL_VAULT_DB_NAME, "personal.db");
    assert!(basepass_store::VaultRole::Owner.can_write_items());
    assert!(basepass_store::VaultRole::Owner.can_manage_agent_seats());
    assert!(basepass_store::VaultRole::Admin.can_manage_agent_seats());
    assert!(!basepass_store::VaultRole::Editor.can_manage_agent_seats());
    assert!(!basepass_store::VaultRole::Viewer.can_write_items());
    assert!(!basepass_store::VaultRole::Viewer.can_manage_agent_seats());
}
