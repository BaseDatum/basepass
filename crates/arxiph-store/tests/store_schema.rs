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

    // 1. Trigger rejects inserting any second vault_meta row.
    let fake_id = VaultId::new_v7(1_767_052_800_000, [0xee; 10]).to_string();
    let trigger_err = vault.privatebase().execute(
        "INSERT INTO vault_meta (vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
         VALUES (?1, 'Evil', 1, 'standard', 0, 0)",
        (fake_id.as_str(),),
    );
    assert!(
        trigger_err.is_err(),
        "singleton BEFORE INSERT trigger must reject second vault_meta rows"
    );

    // 1b. Private Base PK immutability trigger prevents mutating vault_id in place.
    let real_id = vault.vault_id().to_string();
    let pk_err = vault.privatebase().execute(
        "UPDATE vault_meta SET vault_id = ?1 WHERE vault_id = ?2",
        (fake_id.as_str(), real_id.as_str()),
    );
    assert!(
        pk_err.is_err(),
        "PK immutability guard must reject in-place vault_meta.vault_id substitution"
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
            "INSERT INTO vault_meta (vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
             VALUES (?1, 'Downgraded', 1, 'standard', 0, 0)",
            (fake_id.as_str(),),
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

    // Clean up injected row and verify reader recovers, then tamper vault_id by replacing the row.
    vault
        .privatebase()
        .execute(
            "DELETE FROM vault_meta WHERE vault_id = ?1",
            (fake_id.as_str(),),
        )
        .expect("delete injected row");
    assert_eq!(
        vault.security_level().expect("recovered"),
        SecurityLevel::Cnsa2
    );

    // 3. Single row whose vault_id is NOT this vault's own id MUST fail closed.
    vault
        .privatebase()
        .execute(
            "DELETE FROM vault_meta WHERE vault_id = ?1",
            (real_id.as_str(),),
        )
        .expect("delete real row");
    vault
        .privatebase()
        .execute(
            "INSERT INTO vault_meta (vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
             VALUES (?1, 'Forged', 1, 'cnsa_2_0', 0, 0)",
            (fake_id.as_str(),),
        )
        .expect("insert forged single row");
    assert!(
        matches!(vault.security_level(), Err(StoreError::Schema(_))),
        "security_level() must fail closed when vault_meta.vault_id != vault's own id"
    );
    assert_ne!(vault.vault_id().to_string(), fake_id);

    drop(db);
    vault.close().await;
}

/// Helper: derive the deterministic `VaultId` that `ArxiphVault` computes from `pb.database_id()`.
fn derive_expected_vault_id(db_id: privatebase::DatabaseId) -> arxiph_core::ids::VaultId {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&db_id.as_bytes()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    arxiph_core::ids::VaultId::from_uuid(uuid::Uuid::from_bytes(bytes))
}

fn slotted_test_pb_options(key_slot: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .network_enabled(false)
        .lan_discovery(false)
}

fn slotted_vault_options(
    vault_name: &str,
    key_slot: &str,
    profile: VaultProfile,
) -> VaultOpenOptions {
    VaultOpenOptions::new(vault_name)
        .with_profile(profile)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(slotted_test_pb_options(key_slot))
}

/// Exact stray `BEFORE INSERT` trigger installed by `35bef6c`..`c175165` onto pre-existing vaults.
const STRAY_C175165_SINGLETON_TRIGGER_DDL: &str = "\
CREATE TRIGGER IF NOT EXISTS arxiph_vault_meta_singleton_insert
BEFORE INSERT ON vault_meta
FOR EACH ROW
WHEN NEW.singleton != 'singleton'
BEGIN
    SELECT RAISE(ABORT, 'vault_meta singleton key must be ''singleton''');
END;";

/// Seed a pre-`35bef6c` vault fixture (old `vault_meta` DDL with `vault_id TEXT PRIMARY KEY`,
/// real `vault_item_key` secret column, synced tables, and optional stray `c175165` trigger).
async fn seed_pre_35bef6c_vault_fixture(
    db_path: &std::path::Path,
    key_slot: &str,
    profile: VaultProfile,
    include_security_level: bool,
    install_stray_c175165_trigger: bool,
) -> (arxiph_core::ids::VaultId, arxiph_crypto::VaultItemKey) {
    use arxiph_crypto::{VaultKey, derive_vault_item_key};
    use privatebase::sync_engine::EngineDatabaseAccess as _;
    use privatebase::{PrivateBase, SecretValue, SyncTableOptions};

    let pb = PrivateBase::open_with(db_path, slotted_test_pb_options(key_slot))
        .await
        .expect("open raw PrivateBase for pre-35bef6c fixture");
    let db = pb.database().expect("db handle");

    // Pre-35bef6c vault_meta DDL (no `singleton` column; optionally no `security_level` column).
    let old_vault_meta_ddl = if include_security_level {
        "CREATE TABLE IF NOT EXISTS vault_meta (
            vault_id TEXT PRIMARY KEY NOT NULL,
            vault_name TEXT NOT NULL DEFAULT '',
            vault_item_key BLOB NOT NULL DEFAULT X'',
            key_version INTEGER NOT NULL DEFAULT 1,
            security_level TEXT NOT NULL DEFAULT 'standard',
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            updated_at_ms INTEGER NOT NULL DEFAULT 0
        )"
    } else {
        "CREATE TABLE IF NOT EXISTS vault_meta (
            vault_id TEXT PRIMARY KEY NOT NULL,
            vault_name TEXT NOT NULL DEFAULT '',
            vault_item_key BLOB NOT NULL DEFAULT X'',
            key_version INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            updated_at_ms INTEGER NOT NULL DEFAULT 0
        )"
    };
    pb.execute(old_vault_meta_ddl, ())
        .expect("create legacy vault_meta");

    // Create the remaining 13 core tables and register all 14 tables as in pre-35bef6c builds.
    for &ddl in arxiph_store::schema::SCHEMA_DDL.iter().skip(1) {
        pb.execute(ddl, ()).expect("create remaining table/index");
    }
    let sync_opts = SyncTableOptions::default();
    for &table in SYNCED_TABLES {
        let rules = if table == "vault_meta" && !include_security_level {
            crdt_merge::TableMergeRules::default()
        } else {
            arxiph_store::schema::merge_rules_for_table(table).expect("merge rules")
        };
        db.sync_table_with_rules(table, &sync_opts, &rules)
            .expect("sync legacy table");
    }
    for &(table, col) in SECRET_COLUMNS {
        pb.declare_secret_column(table, col)
            .expect("declare secret column");
    }
    let blob_settings = arxiph_store::schema::blob_settings_for_profile(profile);
    for &(table, col) in BLOB_COLUMNS {
        pb.set_blob_policy(table, col, &blob_settings)
            .expect("set blob policy");
    }

    // Seed a real vault_meta row and real 32-byte VaultItemKey secret.
    let vault_id = derive_expected_vault_id(pb.database_id());
    let id_str = vault_id.to_string();
    let vk = VaultKey::try_generate().expect("generate VaultKey");
    let vik = derive_vault_item_key(&vk, vault_id.as_uuid());
    if include_security_level {
        pb.execute(
            "INSERT INTO vault_meta (vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
             VALUES (?1, 'Legacy Owner Vault', 1, 'standard', 1700000000000, 1700000000000)",
            (&id_str,),
        )
        .expect("insert legacy vault_meta row");
    } else {
        pb.execute(
            "INSERT INTO vault_meta (vault_id, vault_name, key_version, created_at_ms, updated_at_ms) \
             VALUES (?1, 'Legacy Owner Vault', 1, 1700000000000, 1700000000000)",
            (&id_str,),
        )
        .expect("insert pre-cnsa vault_meta row");
    }
    pb.set_secret(
        "vault_meta",
        (&id_str,),
        "vault_item_key",
        SecretValue::blob(vik.as_bytes().to_vec()),
    )
    .expect("set legacy vault_item_key");

    // Simulate a vault that was already opened once by a c175165 build (stray NEW.singleton trigger).
    if install_stray_c175165_trigger {
        db.with_connection(|conn| {
            conn.execute_batch(STRAY_C175165_SINGLETON_TRIGGER_DDL)
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
        })
        .expect("install stray c175165 trigger");
        // c175165 also ran sync_table_with_rules after installing the trigger.
        let rules = if include_security_level {
            arxiph_store::schema::merge_rules_for_table("vault_meta").expect("rules")
        } else {
            crdt_merge::TableMergeRules::default()
        };
        db.sync_table_with_rules("vault_meta", &sync_opts, &rules)
            .expect("re-sync after stray trigger");
    }

    drop(db);
    pb.close().await;
    (vault_id, vik)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_35bef6c_vault_opens_migrates_and_heals_stray_trigger_desktop_and_mobile() {
    use arxiph_core::ids::ItemId;
    use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
    use arxiph_crypto::SecurityLevel;
    use arxiph_crypto::secret::{ExposeSecret, SecretString};
    use arxiph_store::{ItemType, VaultStore as _};
    use privatebase::sync_engine::EngineDatabaseAccess as _;

    let cases = [
        ("desktop-clean", VaultProfile::Desktop, true, false),
        ("desktop-stray-trigger", VaultProfile::Desktop, true, true),
        ("mobile-clean", VaultProfile::Mobile, true, false),
        ("mobile-stray-trigger", VaultProfile::Mobile, true, true),
        (
            "desktop-pre-cnsa-no-sec-level",
            VaultProfile::Desktop,
            false,
            false,
        ),
        (
            "mobile-pre-cnsa-stray-trigger",
            VaultProfile::Mobile,
            false,
            true,
        ),
    ];

    for (label, profile, has_sec_level, with_stray_trigger) in cases {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join(format!("{label}.db"));
        let key_slot = format!("vault-meta-mig-{label}");

        let (expected_vault_id, expected_vik) = seed_pre_35bef6c_vault_fixture(
            &db_path,
            &key_slot,
            profile,
            has_sec_level,
            with_stray_trigger,
        )
        .await;

        // Open with current ArxiphVault code (must heal stray trigger, upgrade missing columns,
        // never skip migration on Mobile, and pass strict vault_meta reads).
        let vault = ArxiphVault::open(
            &db_path,
            slotted_vault_options("FallbackName", &key_slot, profile),
        )
        .await
        .unwrap_or_else(|e| panic!("[{label}] failed to open pre-35bef6c vault: {e}"));

        // 1. Unlock-path reads (strict reader, vault_id, vault_name, security_level, vault_item_key).
        assert_eq!(vault.vault_id(), expected_vault_id, "[{label}] vault_id");
        assert_eq!(
            vault.vault_name().expect("vault_name").as_deref(),
            Some("Legacy Owner Vault"),
            "[{label}] vault_name"
        );
        assert_eq!(
            vault.security_level().expect("security_level"),
            SecurityLevel::Standard,
            "[{label}] existing vault must remain Standard until explicitly upgraded"
        );

        let id_str = expected_vault_id.to_string();
        let key_handle = vault
            .privatebase()
            .get_secret("vault_meta", (&id_str,), "vault_item_key")
            .expect("get_secret vault_item_key")
            .expect("vault_item_key present");
        let key_bytes = key_handle.reveal_bytes().expect("reveal vault_item_key");
        assert_eq!(
            key_bytes.as_slice(),
            expected_vik.as_bytes(),
            "[{label}] vault_item_key preserved intact"
        );
        drop(key_bytes);
        key_handle.close();

        // 2. Stray trigger must be gone and replaced with the row-count singleton guard.
        let db = vault.privatebase().database().expect("db");
        let trigger_sql: String = db
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'arxiph_vault_meta_singleton_insert'",
                    [],
                    |row| row.get(0),
                )
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
            })
            .expect("singleton trigger present");
        assert!(
            !trigger_sql.contains("NEW.singleton"),
            "[{label}] stray NEW.singleton trigger must be replaced, got: {trigger_sql}"
        );
        assert!(
            trigger_sql.contains("COUNT(*)"),
            "[{label}] row-count singleton guard must be installed, got: {trigger_sql}"
        );

        // 3. Item write + read using the preserved VaultItemKey, plus vault_meta write (upgrade to CNSA 2.0).
        let now_ms = 1_767_052_800_000_u64;
        let item_id = ItemId::new_v7(now_ms, [0x42; 10]);
        let item = VaultItem::new(
            ItemMetadata::new(
                item_id,
                expected_vault_id,
                ItemType::Login,
                "Migrated Login",
                now_ms,
            ),
            ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
                username: Some("owner@arxiph.com".to_owned()),
                password: Some(SecretString::from("Tr0ub4dor&3-Migrated")),
                ..LoginItem::default()
            }))),
        )
        .expect("build item");
        vault
            .put_item(&item, now_ms)
            .await
            .unwrap_or_else(|e| panic!("[{label}] put_item failed: {e}"));
        let fetched = vault.get_item(item_id).await.expect("get_item");
        let ItemContent::Login(login) = &fetched.payload.content else {
            panic!("[{label}] expected Login item");
        };
        assert_eq!(
            login
                .password
                .as_ref()
                .map(|p| p.expose_secret().to_owned())
                .as_deref(),
            Some("Tr0ub4dor&3-Migrated")
        );

        // Upgrade security_level (writes vault_meta.security_level, key_version, vault_item_key).
        let signing_key = vault
            .load_or_create_signing_key(SecurityLevel::Cnsa2, now_ms + 1_000)
            .expect("load_or_create_signing_key");
        let report = vault
            .set_security_level(SecurityLevel::Cnsa2, &[], &signing_key, now_ms + 1_000)
            .unwrap_or_else(|e| panic!("[{label}] set_security_level failed: {e}"));
        assert_eq!(report.previous_key_version, 1);
        assert_eq!(report.new_key_version, 2);
        assert_eq!(
            vault.security_level().expect("upgraded level"),
            SecurityLevel::Cnsa2
        );
        // Existing item still decrypts after vault_meta rotation write.
        let fetched_after = vault
            .get_item(item_id)
            .await
            .expect("get_item after rotation");
        assert_eq!(fetched_after.metadata.title, "Migrated Login");

        // 4. Sync registration, Ranked merge rule, secret column, and trigger guard all intact.
        let validated = validate_all_synced_tables(vault.privatebase())
            .unwrap_or_else(|e| panic!("[{label}] validate_all_synced_tables failed: {e}"));
        assert_eq!(validated.len(), 14);
        let vm_info = vault
            .privatebase()
            .list_synced_tables()
            .expect("list_synced_tables")
            .into_iter()
            .find(|t| t.table_name == "vault_meta")
            .expect("vault_meta synced");
        assert_eq!(vm_info.pk_columns, vec!["vault_id".to_owned()]);
        let vm_rules = db
            .column_merge_rules("vault_meta")
            .expect("vault_meta rules");
        assert_eq!(
            vm_rules.rule_for("security_level"),
            ColumnMergeRule::Ranked(RankTable::new(["standard", "cnsa_2_0"]).expect("rank"))
        );
        let secrets = vault
            .privatebase()
            .list_secret_columns()
            .expect("list_secret_columns");
        assert!(
            secrets
                .get("vault_meta")
                .is_some_and(|cols| cols.contains("vault_item_key"))
        );
        // Attempting to insert a second vault_meta row is rejected by the singleton trigger.
        let second_row_err = vault.privatebase().execute(
            "INSERT INTO vault_meta (vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
             VALUES ('00000000-0000-7000-8000-000000000001', 'Injected', 1, 'standard', 0, 0)",
            (),
        );
        assert!(second_row_err.is_err(), "[{label}] second row must abort");

        // 5. Running initialize_schema a second time is an idempotent no-op: vault_meta keeps
        //    its exact table_id, data, secret key, and trigger; on Mobile the fast path also
        //    performs zero DDL (PRAGMA schema_version unchanged).
        let tbl_id_before = vm_info.table_id;
        let sv_before: i64 = db
            .with_connection(|conn| {
                conn.query_row("PRAGMA schema_version", [], |r| r.get(0))
                    .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
            })
            .expect("schema_version before");
        arxiph_store::schema::initialize_schema(vault.privatebase(), profile)
            .expect("second initialize_schema");
        let sv_after: i64 = db
            .with_connection(|conn| {
                conn.query_row("PRAGMA schema_version", [], |r| r.get(0))
                    .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
            })
            .expect("schema_version after");
        if profile == VaultProfile::Mobile {
            assert_eq!(
                sv_before, sv_after,
                "[{label}] second Mobile initialize_schema must hit fast path with zero DDL"
            );
        }
        let vm_info_after = vault
            .privatebase()
            .list_synced_tables()
            .expect("list_synced_tables after")
            .into_iter()
            .find(|t| t.table_name == "vault_meta")
            .expect("vault_meta still synced");
        assert_eq!(
            vm_info_after.table_id, tbl_id_before,
            "[{label}] second initialize_schema must preserve vault_meta table_id"
        );
        assert_eq!(
            vault.security_level().expect("level after second init"),
            SecurityLevel::Cnsa2
        );
        assert_eq!(
            vault
                .vault_name()
                .expect("name after second init")
                .as_deref(),
            Some("Legacy Owner Vault")
        );
        let fetched_again = vault
            .get_item(item_id)
            .await
            .expect("get_item after second init");
        assert_eq!(fetched_again.metadata.title, "Migrated Login");

        drop(db);
        vault.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c175165_singleton_pk_vault_migrates_back_to_vault_id_pk_and_rejects_multi_row() {
    use arxiph_crypto::{SecurityLevel, VaultKey, derive_vault_item_key};
    use arxiph_store::{StoreError, VaultStore as _};
    use privatebase::sync_engine::EngineDatabaseAccess as _;
    use privatebase::{PrivateBase, SecretValue, SyncTableOptions};

    // 1. Single-row c175165 vault (with `singleton TEXT PRIMARY KEY NOT NULL`) migrates cleanly.
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("c175165-single.db");
    let key_slot = "vault-meta-c175165-single";

    let pb = PrivateBase::open_with(&db_path, slotted_test_pb_options(key_slot))
        .await
        .expect("open raw pb");
    let db = pb.database().expect("db");
    pb.execute(
        "CREATE TABLE IF NOT EXISTS vault_meta (
            singleton TEXT PRIMARY KEY NOT NULL,
            vault_id TEXT NOT NULL DEFAULT '',
            vault_name TEXT NOT NULL DEFAULT '',
            vault_item_key BLOB NOT NULL DEFAULT X'',
            key_version INTEGER NOT NULL DEFAULT 1,
            security_level TEXT NOT NULL DEFAULT 'cnsa_2_0',
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            updated_at_ms INTEGER NOT NULL DEFAULT 0
        )",
        (),
    )
    .expect("create c175165 vault_meta");
    db.with_connection(|conn| {
        conn.execute_batch(STRAY_C175165_SINGLETON_TRIGGER_DDL)
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
    })
    .expect("install c175165 trigger");
    db.sync_table_with_rules(
        "vault_meta",
        &SyncTableOptions::default(),
        &arxiph_store::schema::merge_rules_for_table("vault_meta").expect("rules"),
    )
    .expect("sync c175165 vault_meta");
    pb.declare_secret_column("vault_meta", "vault_item_key")
        .expect("declare secret");

    let vault_id = derive_expected_vault_id(pb.database_id());
    let id_str = vault_id.to_string();
    let vk = VaultKey::try_generate().expect("vk");
    let vik = derive_vault_item_key(&vk, vault_id.as_uuid());
    pb.execute(
        "INSERT INTO vault_meta (singleton, vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
         VALUES ('singleton', ?1, 'C175165 Vault', 3, 'cnsa_2_0', 1700000000000, 1700000000000)",
        (&id_str,),
    )
    .expect("insert c175165 row");
    pb.set_secret(
        "vault_meta",
        ("singleton",),
        "vault_item_key",
        SecretValue::blob(vik.as_bytes().to_vec()),
    )
    .expect("set secret");
    drop(db);
    pb.close().await;

    let vault = ArxiphVault::open(
        &db_path,
        slotted_vault_options("Ignored", key_slot, VaultProfile::Desktop),
    )
    .await
    .expect("migrate c175165 single-row vault");
    assert_eq!(vault.vault_id(), vault_id);
    assert_eq!(
        vault.vault_name().expect("name").as_deref(),
        Some("C175165 Vault")
    );
    assert_eq!(vault.security_level().expect("level"), SecurityLevel::Cnsa2);
    let key_handle = vault
        .privatebase()
        .get_secret("vault_meta", (&id_str,), "vault_item_key")
        .expect("get secret")
        .expect("secret present");
    assert_eq!(
        key_handle.reveal_bytes().expect("reveal").as_slice(),
        vik.as_bytes()
    );
    key_handle.close();
    let vm_info = vault
        .privatebase()
        .list_synced_tables()
        .expect("synced tables")
        .into_iter()
        .find(|t| t.table_name == "vault_meta")
        .expect("vault_meta synced");
    assert_eq!(vm_info.pk_columns, vec!["vault_id".to_owned()]);
    vault.close().await;

    // 2. Multi-row vault_meta (both pre-35bef6c and c175165) MUST fail closed, never guessing.
    let multi_path = tmp.path().join("c175165-multi.db");
    let multi_slot = "vault-meta-c175165-multi";
    let pb2 = PrivateBase::open_with(&multi_path, slotted_test_pb_options(multi_slot))
        .await
        .expect("open raw pb2");
    pb2.execute(
        "CREATE TABLE IF NOT EXISTS vault_meta (
            singleton TEXT PRIMARY KEY NOT NULL,
            vault_id TEXT NOT NULL DEFAULT '',
            vault_name TEXT NOT NULL DEFAULT '',
            vault_item_key BLOB NOT NULL DEFAULT X'',
            key_version INTEGER NOT NULL DEFAULT 1,
            security_level TEXT NOT NULL DEFAULT 'cnsa_2_0',
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            updated_at_ms INTEGER NOT NULL DEFAULT 0
        )",
        (),
    )
    .expect("create multi vault_meta");
    let vid2 = derive_expected_vault_id(pb2.database_id()).to_string();
    pb2.execute(
        "INSERT INTO vault_meta (singleton, vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
         VALUES ('singleton', ?1, 'Real', 1, 'cnsa_2_0', 10, 10)",
        (&vid2,),
    )
    .expect("insert row 1");
    pb2.execute(
        "INSERT INTO vault_meta (singleton, vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
         VALUES ('evil', '00000000-0000-7000-8000-000000000099', 'Evil', 1, 'standard', 0, 0)",
        (),
    )
    .expect("insert row 2");
    pb2.close().await;

    let multi_err = ArxiphVault::open(
        &multi_path,
        slotted_vault_options("Multi", multi_slot, VaultProfile::Desktop),
    )
    .await
    .expect_err("multi-row vault_meta must fail closed instead of guessing");
    assert!(
        matches!(multi_err, StoreError::Schema(_)),
        "expected StoreError::Schema on multi-row migration, got {multi_err:?}"
    );
}
