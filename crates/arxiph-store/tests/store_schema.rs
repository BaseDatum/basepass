// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Schema & CRDT conformance tests (BP-15 Done-When #1):
//! verifies all 14 synced tables pass `sqlite_change_capture::validate_table_for_sync`
//! with zero violations, plus exact merge rules, secret columns, column history depths,
//! and desktop/mobile sealed blob policies.

use arxiph_store::schema::{
    BLOB_COLUMNS, COLUMN_HISTORY_DEPTHS, MOBILE_BLOB_CACHE_BUDGET_BYTES, SECRET_COLUMNS,
    SYNCED_TABLES, validate_all_synced_tables,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use crdt_merge::{ColumnMergeRule, RankTable};
use privatebase::{BlobFetchPolicy, BlobStorageMode, LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

fn offline_test_options(profile: VaultProfile) -> VaultOpenOptions {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    VaultOpenOptions::new("SchemaTest")
        .with_profile(profile)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb_opts)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_14_synced_tables_pass_validate_table_for_sync() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_test_options(VaultProfile::Desktop),
    )
    .await
    .expect("open ArxiphVault");

    assert_eq!(ArxiphVault::schema_tables().len(), 14);
    assert_eq!(ArxiphVault::schema_tables(), SYNCED_TABLES);

    let validated = validate_all_synced_tables(vault.privatebase())
        .expect("all 14 synced tables must pass validate_table_for_sync with zero violations");
    assert_eq!(validated.len(), 14);

    let synced_names: Vec<String> = vault
        .privatebase()
        .list_synced_tables()
        .expect("list synced tables")
        .into_iter()
        .map(|info| info.table_name)
        .collect();
    for &table in SYNCED_TABLES {
        assert!(
            synced_names.iter().any(|name| name == table),
            "expected table '{table}' to be registered as synced"
        );
    }

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn merge_rules_secret_columns_history_and_blob_policies_match_contract() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Desktop profile: Eager sealed blobs + full merge rules + secret columns + history.
    let desktop = ArxiphVault::open(
        tmp.path().join("desktop.db"),
        offline_test_options(VaultProfile::Desktop),
    )
    .await
    .expect("open desktop vault");

    let db = desktop.privatebase().database().expect("database handle");

    let item_rules = db
        .column_merge_rules("vault_items")
        .expect("vault_items merge rules");
    assert_eq!(item_rules.rule_for("use_count"), ColumnMergeRule::Counter);
    assert_eq!(item_rules.rule_for("last_used_at_ms"), ColumnMergeRule::Max);
    assert_eq!(
        item_rules.rule_for("password_changed_at_ms"),
        ColumnMergeRule::Max
    );

    let passkey_rules = db
        .column_merge_rules("item_passkeys")
        .expect("item_passkeys merge rules");
    assert_eq!(passkey_rules.rule_for("sign_count"), ColumnMergeRule::Max);
    assert_eq!(
        passkey_rules.rule_for("last_used_at_ms"),
        ColumnMergeRule::Max
    );

    let send_rules = db.column_merge_rules("sends").expect("sends merge rules");
    assert_eq!(
        send_rules.rule_for("status"),
        ColumnMergeRule::Ranked(RankTable::new(["active", "expired", "revoked"]).expect("rank"))
    );
    assert_eq!(send_rules.rule_for("revoked_at_ms"), ColumnMergeRule::Max);

    let req_rules = db
        .column_merge_rules("data_requests")
        .expect("data_requests merge rules");
    assert_eq!(
        req_rules.rule_for("status"),
        ColumnMergeRule::Ranked(
            RankTable::new(["open", "fulfilled", "expired", "revoked"]).expect("rank")
        )
    );
    assert_eq!(
        req_rules.rule_for("submission_count"),
        ColumnMergeRule::Counter
    );
    assert_eq!(req_rules.rule_for("revoked_at_ms"), ColumnMergeRule::Max);

    // Verify declared secret columns and confirm send_payloads / activity_events have none.
    let secrets = desktop
        .privatebase()
        .list_secret_columns()
        .expect("list secret columns");
    for &(table, col) in SECRET_COLUMNS {
        assert!(
            secrets.get(table).is_some_and(|cols| cols.contains(col)),
            "expected {table}.{col} to be declared secret"
        );
    }
    assert!(
        secrets
            .get("send_payloads")
            .is_none_or(|cols| cols.is_empty()),
        "send_payloads must NOT have secret columns so share_link exports rows.json"
    );
    assert!(
        secrets
            .get("activity_events")
            .is_none_or(|cols| cols.is_empty()),
        "activity_events must remain strictly metadata-only"
    );

    // Verify per-column history depths.
    let history = desktop
        .privatebase()
        .list_history_policies()
        .expect("list history policies");
    for &(table, col, expected_depth) in COLUMN_HISTORY_DEPTHS {
        assert_eq!(
            history.get(&(table.to_owned(), col.to_owned())).copied(),
            Some(expected_depth),
            "unexpected history depth for {table}.{col}"
        );
    }

    // Verify Desktop blob policies (Sealed + Eager).
    for &(table, col) in BLOB_COLUMNS {
        let policy = desktop
            .privatebase()
            .blob_policy(table, col)
            .expect("blob policy")
            .expect("blob policy set");
        assert_eq!(policy.storage, BlobStorageMode::Sealed);
        assert_eq!(policy.fetch, BlobFetchPolicy::Eager);
        assert_eq!(policy.inline_threshold, None);
    }

    drop(db);
    desktop.close().await;

    // 2. Mobile profile: Sealed + OnDemand(128 MiB).
    let mobile = ArxiphVault::open(
        tmp.path().join("mobile.db"),
        offline_test_options(VaultProfile::Mobile),
    )
    .await
    .expect("open mobile vault");

    for &(table, col) in BLOB_COLUMNS {
        let policy = mobile
            .privatebase()
            .blob_policy(table, col)
            .expect("mobile blob policy")
            .expect("mobile blob policy set");
        assert_eq!(policy.storage, BlobStorageMode::Sealed);
        assert_eq!(
            policy.fetch,
            BlobFetchPolicy::OnDemand {
                cache_budget_bytes: MOBILE_BLOB_CACHE_BUDGET_BYTES,
            }
        );
        assert_eq!(policy.inline_threshold, None);
    }

    mobile.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_meta_enforces_singleton_and_rejects_injected_rows_and_wrong_vault_id() {
    use arxiph_core::ids::VaultId;
    use arxiph_crypto::SecurityLevel;
    use arxiph_store::schema::VAULT_META_SINGLETON_KEY;
    use arxiph_store::{StoreError, VaultStore as _};
    use privatebase::sync_engine::EngineDatabaseAccess as _;

    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("singleton.db"),
        offline_test_options(VaultProfile::Desktop).with_security_level(SecurityLevel::Cnsa2),
    )
    .await
    .expect("open CNSA 2.0 vault");

    assert_eq!(vault.security_level().expect("level"), SecurityLevel::Cnsa2);

    // 1. Trigger rejects inserting any second vault_meta row with a non-singleton key.
    let fake_id = VaultId::new_v7(1_767_052_800_000, [0xee; 10]).to_string();
    let trigger_err = vault.privatebase().execute(
        "INSERT INTO vault_meta (singleton, vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
         VALUES (?1, ?2, 'Evil', 1, 'standard', 0, 0)",
        ("evil", fake_id.as_str()),
    );
    assert!(
        trigger_err.is_err(),
        "singleton BEFORE INSERT trigger must reject non-singleton vault_meta rows"
    );

    // 2. Even if an attacker injects a second row bypassing the local trigger (e.g., via crafted
    //    CRDT batch or SQLite tampering with created_at_ms = 0 and security_level = 'standard'),
    //    the reader MUST fail closed instead of downgrading or hijacking vault_item_key.
    let db = vault.privatebase().database().expect("db");
    db.with_connection(|conn| {
        conn.execute_batch("DROP TRIGGER IF EXISTS arxiph_vault_meta_singleton_insert;")
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
    })
    .expect("drop trigger to simulate injected row");

    vault
        .privatebase()
        .execute(
            "INSERT INTO vault_meta (singleton, vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, 'Downgraded', 1, 'standard', 0, 0)",
            ("injected", fake_id.as_str()),
        )
        .expect("insert simulated injected row");

    assert!(
        matches!(vault.security_level(), Err(StoreError::Schema(_))),
        "security_level() must fail closed when vault_meta has >1 row"
    );
    assert!(
        matches!(vault.vault_name(), Err(StoreError::Schema(_))),
        "vault_name() must fail closed when vault_meta has >1 row"
    );

    // Clean up injected row and verify reader recovers, then tamper vault_id on the single row.
    vault
        .privatebase()
        .execute("DELETE FROM vault_meta WHERE singleton = ?1", ("injected",))
        .expect("delete injected row");
    assert_eq!(
        vault.security_level().expect("recovered"),
        SecurityLevel::Cnsa2
    );

    // 3. Single row whose vault_id is NOT this vault's own id MUST fail closed.
    vault
        .privatebase()
        .execute(
            "UPDATE vault_meta SET vault_id = ?1 WHERE singleton = ?2",
            (fake_id.as_str(), VAULT_META_SINGLETON_KEY),
        )
        .expect("tamper vault_id");
    assert!(
        matches!(vault.security_level(), Err(StoreError::Schema(_))),
        "security_level() must fail closed when vault_meta.vault_id != vault's own id"
    );
    assert_ne!(vault.vault_id().to_string(), fake_id);

    drop(db);
    vault.close().await;
}
