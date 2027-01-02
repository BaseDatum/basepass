// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for enterprise tenant hooks (`tenant-v1`), unconditional `personal.db`
//! escrow/anchoring refusal, and offline-verified `.pbevidence` compliance export (BP-21).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::SecretString;
use arxiph_crypto::signature::signing_key_from_seeds_deterministic;
use arxiph_store::shared::{
    PERSONAL_VAULT_DB_NAME, SharedVaultManager, TenantAnchorOptions, VerifyOptions,
    verify_evidence_pack_offline,
};
use arxiph_store::{ArxiphVault, ItemType, StoreError, VaultOpenOptions, VaultProfile, VaultStore};
use privatebase::evidence::Period;
use privatebase::roles::Role;
use privatebase::shares::ShareOptions;
use privatebase::sync_engine::share::setup::{
    InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
    detach_share_runtime,
};
use privatebase::tenant::{CreateTenantOptions, TenantPolicy};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

const TEST_APP_ID: [u8; 16] = [0xB3; 16];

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
            relay_hint: "relay://w3-share-tenant.local:4433".to_owned(),
            handshake_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(10),
            mailbox_transport: Some(Arc::clone(hub) as Arc<dyn ShareMailboxTransport>),
            ..ShareSetupConfig::default()
        },
    );
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_vault_is_unconditionally_refused_for_enterprise_tenant_operations() {
    let tmp = TempDir::new().expect("tempdir");

    // Case 1: file basename is `personal.db` (even if logical database_name is default "main").
    let personal_by_file = ArxiphVault::open(
        tmp.path().join(PERSONAL_VAULT_DB_NAME),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-ten-pfile", "main")),
    )
    .await
    .expect("open personal.db");

    let mgr1 = SharedVaultManager::new(&personal_by_file);
    let err_create_1 = mgr1
        .create_enterprise_tenant(CreateTenantOptions {
            name: "Acme Corp".to_owned(),
            additional_keyholders: Vec::new(),
            threshold: None,
            policy: TenantPolicy::default(),
        })
        .expect_err("personal.db must refuse create_enterprise_tenant");
    assert!(
        matches!(err_create_1, StoreError::Validation(ref msg) if msg == "personal.db cannot be escrowed or anchored to an enterprise tenant"),
        "unexpected error: {err_create_1:?}"
    );

    let err_anchor_1 = mgr1
        .anchor_shared_vault_to_tenant(
            &"aa".repeat(32),
            &TenantAnchorOptions {
                tenant_id_hex: "bb".repeat(32),
                require_key_log: true,
            },
        )
        .expect_err("personal.db must refuse anchor_shared_vault_to_tenant");
    assert!(
        matches!(err_anchor_1, StoreError::Validation(ref msg) if msg == "personal.db cannot be escrowed or anchored to an enterprise tenant"),
        "unexpected error: {err_anchor_1:?}"
    );

    // Case 2: logical database_name is `"personal"` even if file path has another filename.
    let personal_by_name = ArxiphVault::open(
        tmp.path().join("user-primary.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-ten-pname", "personal")),
    )
    .await
    .expect("open personal-named db");

    let mgr2 = SharedVaultManager::new(&personal_by_name);
    let err_create_2 = mgr2
        .create_enterprise_tenant(CreateTenantOptions {
            name: "Acme Corp".to_owned(),
            additional_keyholders: Vec::new(),
            threshold: None,
            policy: TenantPolicy::default(),
        })
        .expect_err("database_name 'personal' must refuse create_enterprise_tenant");
    assert!(
        matches!(err_create_2, StoreError::Validation(ref msg) if msg == "personal.db cannot be escrowed or anchored to an enterprise tenant"),
        "unexpected error: {err_create_2:?}"
    );

    personal_by_file.close().await;
    personal_by_name.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_vault_anchors_to_enterprise_tenant_and_exports_offline_verified_evidence() {
    let tmp = TempDir::new().expect("tempdir");
    let hub = InMemoryRendezvousHub::new();
    let t0 = 1_767_052_800_000_u64;

    let team_vault = ArxiphVault::open(
        tmp.path().join("enterprise-finance.db"),
        VaultOpenOptions::new("Finance Shared")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-ten-fin", "finance_shared")),
    )
    .await
    .expect("open finance shared vault");
    configure_hub(&team_vault, &hub);

    // Insert a secret sentinel item so we can verify .pbevidence leaks zero plaintext secrets.
    let secret_sentinel = "ULTRA_SECRET_TREASURY_PASSWORD_998877";
    let item_id = ItemId::new_v7(t0, [0x91; 10]);
    let item = VaultItem::new(
        ItemMetadata::new(
            item_id,
            team_vault.vault_id(),
            ItemType::Login,
            "Treasury Portal",
            t0,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("cfo@acme.test".to_owned()),
            password: Some(SecretString::from(secret_sentinel)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid login item");
    team_vault
        .put_item(&item, t0)
        .await
        .expect("put treasury login");

    let mgr = SharedVaultManager::new(&team_vault);

    // 1. Share the vault in roles-v1 mode.
    let invite = mgr
        .create_shared_vault_invite(ShareOptions::role(Role::Editor))
        .await
        .expect("create roles-mode shared vault");
    assert!(invite.starts_with("privatebase://share/v1/"));
    let shares = team_vault.privatebase().shares().expect("list shares");
    assert_eq!(shares.len(), 1);
    let share_id = shares[0].id.to_hex();

    // 2. Create an enterprise tenant on the non-personal shared vault and anchor the share.
    let tenant = mgr
        .create_enterprise_tenant(CreateTenantOptions {
            name: "Acme Enterprise".to_owned(),
            additional_keyholders: Vec::new(),
            threshold: None,
            policy: TenantPolicy::default(),
        })
        .expect("create enterprise tenant");
    assert_eq!(tenant.name, "Acme Enterprise");
    assert_eq!(tenant.threshold, 1);
    assert_eq!(tenant.anchored_share_count, 0);

    let anchored = mgr
        .anchor_shared_vault_to_tenant(
            &share_id,
            &TenantAnchorOptions {
                tenant_id_hex: tenant.tenant_id_hex.clone(),
                require_key_log: true,
            },
        )
        .expect("anchor shared vault to enterprise tenant");
    assert_eq!(anchored.tenant_id_hex, tenant.tenant_id_hex);
    assert_eq!(anchored.anchored_share_count, 1);

    // 3. Export a .pbevidence compliance pack and verify it offline with evidence_verify.
    let now = now_unix_secs();
    let period = Period::range(now.saturating_sub(3_600), now);

    // Empty attestor trust roots MUST fail closed (never mark verified_offline = true).
    assert!(
        mgr.export_and_verify_evidence(&share_id, period, &VerifyOptions::default())
            .await
            .is_err(),
        "export_and_verify_evidence must fail closed when attestor_keys is empty"
    );

    let attestor_sk =
        signing_key_from_seeds_deterministic([0x91; 32], [0x92; 32]).expect("attestor key");
    let verify_opts = VerifyOptions {
        attestor_keys: vec![attestor_sk.verifying_key().clone()],
        ..VerifyOptions::default()
    };
    let report = mgr
        .export_and_verify_evidence(&share_id, period, &verify_opts)
        .await
        .expect("export and offline-verify .pbevidence pack");

    assert_eq!(report.share_id, share_id);
    assert_eq!(report.period_start_unix_secs, period.from_unix);
    assert_eq!(report.period_end_unix_secs, period.to_unix);
    assert!(report.verified_offline);
    assert!(!report.pack_bytes.is_empty());

    // Offline verification with empty trust roots MUST fail closed even on a valid pack.
    assert!(
        verify_evidence_pack_offline(&report.pack_bytes, &VerifyOptions::default()).is_err(),
        "verify_evidence_pack_offline must fail closed when attestor_keys is empty"
    );

    // Confirm findings JSON parses cleanly and contains zero plaintext secrets.
    let findings_json: serde_json::Value =
        serde_json::from_str(&report.summary_json).expect("valid findings JSON");
    assert_eq!(findings_json["share_id"].as_str(), Some(share_id.as_str()));
    let pack_text = std::str::from_utf8(&report.pack_bytes).expect("utf8 jsonl");
    assert!(!pack_text.contains(secret_sentinel));
    assert!(!report.summary_json.contains(secret_sentinel));

    // Tampering with the exported pack causes offline verification to fail closed.
    let mut tampered = report.pack_bytes.clone();
    tampered.extend_from_slice(b"{\"t\":\"tampered\"}\n");
    assert!(
        verify_evidence_pack_offline(&tampered, &verify_opts).is_err(),
        "tampered .pbevidence pack must fail offline verification"
    );

    // Future reporting window is rejected with Private Base E8811.
    let future_err = mgr
        .export_and_verify_evidence(
            &share_id,
            Period::range(now + 3_600, now + 7_200),
            &verify_opts,
        )
        .await
        .expect_err("future evidence period must fail");
    assert_eq!(future_err.privatebase_code(), Some(8811));

    detach_share_runtime(&team_vault.privatebase().database().expect("finance db"));
    team_vault.close().await;
}
