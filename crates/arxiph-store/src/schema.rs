// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph 14-table CRDT SQLite schema, merge rules, secret columns, column history
//! depths, and sealed blob policies.
//!
//! Every synced table strictly satisfies all 9 Private Base CRDT rules (`R2a` / `R8` / `M08`):
//! - Globally unique `TEXT PRIMARY KEY NOT NULL` (UUIDv7 hyphenated strings) or composite
//!   `NOT NULL` `TEXT` primary key (`item_tags`).
//! - Constant non-NULL `DEFAULT` on every non-PK `NOT NULL` column.
//! - Zero `AUTOINCREMENT`, zero secondary `UNIQUE` constraints/indexes, zero `CHECK`
//!   constraints, zero cascading foreign keys, and zero synced FTS5 virtual tables.

use crdt_merge::{ColumnMergeRule, RankTable, TableMergeRules};
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{
    BlobColumnSettings, BlobFetchPolicy, BlobStorageMode, PrivateBase, SyncTableOptions,
};

use crate::error::StoreError;
use crate::vault::VaultProfile;

/// Default on-demand blob cache budget on mobile profiles (`128 MiB`).
pub const MOBILE_BLOB_CACHE_BUDGET_BYTES: u64 = 128 * 1024 * 1024;

/// Canonical synced column-history table managed by Private Base (`sqlite-change-capture`).
pub const COLUMN_HISTORY_TABLE: &str = sqlite_change_capture::COLUMN_HISTORY_TABLE;

/// Name of the `BEFORE INSERT` SQLite singleton guard trigger installed on `vault_meta`.
pub const VAULT_META_SINGLETON_TRIGGER_NAME: &str = "arxiph_vault_meta_singleton_insert";

/// `BEFORE INSERT` SQLite guard enforcing that `vault_meta` holds at most one row with a
/// non-empty `vault_id` primary key. Installed in [`initialize_schema`].
///
/// Keeping `vault_id` as the primary key preserves full Private Base CRDT wire compatibility
/// with existing pre-A3 vaults, Virtual Devices, and peers while enforcing A3's single-row
/// invariant alongside Private Base's PK immutability trigger, `Writers::Owner`, and the
/// strict reader in `crate::vault_meta`.
pub const VAULT_META_SINGLETON_TRIGGER_DDL: &str = "\
CREATE TRIGGER IF NOT EXISTS arxiph_vault_meta_singleton_insert
BEFORE INSERT ON vault_meta
FOR EACH ROW
WHEN (SELECT COUNT(*) FROM vault_meta) >= 1 OR trim(NEW.vault_id) = ''
BEGIN
    SELECT RAISE(ABORT, 'vault_meta must contain at most one row with a non-empty vault_id');
END;";

/// All 14 Arxiph synced SQLite table names in canonical initialization order.
pub const SYNCED_TABLES: &[&str] = &[
    "vault_meta",
    "folders",
    "vault_items",
    "item_custom_fields",
    "item_uris",
    "item_passkeys",
    "item_attachments",
    "tags",
    "item_tags",
    "send_payloads",
    "sends",
    "data_requests",
    "data_request_submissions",
    "activity_events",
];

/// Every `(table, column)` pair declared as a Private Base secret column.
///
/// Notably, `send_payloads` has **no** secret columns so Private Base `share_link` exports
/// its explicitly chosen fields into `rows.json` (and `SendService` hard-deletes rows on
/// expiry/revocation). `activity_events` is strictly metadata-only and carries zero secrets.
pub const SECRET_COLUMNS: &[(&str, &str)] = &[
    ("vault_meta", "vault_item_key"),
    ("vault_items", "wrapped_item_key"),
    ("vault_items", "username_secret"),
    ("vault_items", "password_secret"),
    ("vault_items", "totp_secret"),
    ("vault_items", "notes_secret"),
    ("vault_items", "payload_secret"),
    ("item_custom_fields", "value_secret"),
    ("item_passkeys", "private_key_secret"),
    ("item_passkeys", "prf_secret_seed"),
    ("item_attachments", "wrapped_file_key"),
    ("data_request_submissions", "payload_secret"),
];

/// Every `(table, column, max_versions)` per-column history retention policy.
pub const COLUMN_HISTORY_DEPTHS: &[(&str, &str, u32)] = &[
    ("vault_items", "payload_secret", 50),
    ("vault_items", "password_secret", 20),
    ("vault_items", "totp_secret", 5),
    ("vault_items", "notes_secret", 10),
    ("item_custom_fields", "value_secret", 10),
];

/// Every `(table, column)` blob-reference column configured with [`BlobStorageMode::Sealed`].
pub const BLOB_COLUMNS: &[(&str, &str)] = &[
    ("item_attachments", "blob_ref"),
    ("send_payloads", "attachment_ref"),
    ("data_request_submissions", "attachment_ref"),
];

/// Ordered DDL statements creating all 14 synced Arxiph tables and non-unique lookup
/// indexes. Idempotent (`CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`).
pub const SCHEMA_DDL: &[&str] = &[
    // 1. vault_meta (singleton row keyed by this vault's deterministic `vault_id` PK)
    "CREATE TABLE IF NOT EXISTS vault_meta (
        vault_id TEXT PRIMARY KEY NOT NULL,
        vault_name TEXT NOT NULL DEFAULT '',
        vault_item_key BLOB NOT NULL DEFAULT X'',
        key_version INTEGER NOT NULL DEFAULT 1,
        security_level TEXT NOT NULL DEFAULT 'cnsa_2_0',
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 2. folders
    "CREATE TABLE IF NOT EXISTS folders (
        id TEXT PRIMARY KEY NOT NULL,
        parent_id TEXT,
        name TEXT NOT NULL DEFAULT '',
        icon TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0,
        trashed_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 3. vault_items
    "CREATE TABLE IF NOT EXISTS vault_items (
        id TEXT PRIMARY KEY NOT NULL,
        item_type INTEGER NOT NULL DEFAULT 1,
        folder_id TEXT,
        title TEXT NOT NULL DEFAULT '',
        subtitle TEXT,
        icon_hint TEXT NOT NULL DEFAULT '',
        favorite INTEGER NOT NULL DEFAULT 0,
        reprompt INTEGER NOT NULL DEFAULT 0,
        has_totp INTEGER NOT NULL DEFAULT 0,
        wrapped_item_key BLOB NOT NULL DEFAULT X'',
        key_version INTEGER NOT NULL DEFAULT 1,
        rev INTEGER NOT NULL DEFAULT 1,
        username_secret TEXT NOT NULL DEFAULT '',
        password_secret TEXT NOT NULL DEFAULT '',
        totp_secret TEXT NOT NULL DEFAULT '',
        notes_secret TEXT NOT NULL DEFAULT '',
        payload_secret BLOB NOT NULL DEFAULT X'',
        use_count INTEGER NOT NULL DEFAULT 0,
        last_used_at_ms INTEGER NOT NULL DEFAULT 0,
        password_changed_at_ms INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0,
        trashed_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 4. item_custom_fields
    "CREATE TABLE IF NOT EXISTS item_custom_fields (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        field_type TEXT NOT NULL DEFAULT 'text',
        label TEXT NOT NULL DEFAULT '',
        value_plain TEXT NOT NULL DEFAULT '',
        value_secret TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 5. item_uris
    "CREATE TABLE IF NOT EXISTS item_uris (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        uri TEXT NOT NULL DEFAULT '',
        registered_domain TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL DEFAULT '',
        scheme TEXT NOT NULL DEFAULT '',
        match_type INTEGER NOT NULL DEFAULT -1,
        sort_order INTEGER NOT NULL DEFAULT 0
    )",
    // 6. item_passkeys
    "CREATE TABLE IF NOT EXISTS item_passkeys (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        credential_id BLOB NOT NULL DEFAULT X'',
        rp_id TEXT NOT NULL DEFAULT '',
        rp_name TEXT,
        user_handle BLOB,
        user_name TEXT,
        user_display_name TEXT,
        key_algorithm INTEGER NOT NULL DEFAULT -7,
        private_key_secret BLOB NOT NULL DEFAULT X'',
        prf_secret_seed BLOB NOT NULL DEFAULT X'',
        sign_count INTEGER NOT NULL DEFAULT 0,
        discoverable INTEGER NOT NULL DEFAULT 1,
        backup_eligible INTEGER NOT NULL DEFAULT 1,
        backup_state INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        last_used_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 7. item_attachments
    "CREATE TABLE IF NOT EXISTS item_attachments (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        file_name TEXT NOT NULL DEFAULT '',
        media_type TEXT,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        blob_ref BLOB NOT NULL DEFAULT X'',
        wrapped_file_key BLOB NOT NULL DEFAULT X'',
        created_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 8. tags
    "CREATE TABLE IF NOT EXISTS tags (
        id TEXT PRIMARY KEY NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        color TEXT,
        created_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 9. item_tags
    "CREATE TABLE IF NOT EXISTS item_tags (
        item_id TEXT NOT NULL,
        tag_id TEXT NOT NULL,
        PRIMARY KEY (item_id, tag_id)
    )",
    // 10. send_payloads (NO secret columns — ephemeral, hard-deleted on expiry/revoke)
    "CREATE TABLE IF NOT EXISTS send_payloads (
        id TEXT PRIMARY KEY NOT NULL,
        send_kind TEXT NOT NULL DEFAULT 'text',
        title TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        attachment_ref BLOB,
        hide_sender INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 11. sends
    "CREATE TABLE IF NOT EXISTS sends (
        id TEXT PRIMARY KEY NOT NULL,
        payload_id TEXT NOT NULL DEFAULT '',
        pb_link_id TEXT NOT NULL DEFAULT '',
        source_item_id TEXT,
        name TEXT NOT NULL DEFAULT '',
        send_kind TEXT NOT NULL DEFAULT 'text',
        status TEXT NOT NULL DEFAULT 'active',
        max_opens INTEGER,
        opens INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        revoked_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 12. data_requests
    "CREATE TABLE IF NOT EXISTS data_requests (
        id TEXT PRIMARY KEY NOT NULL,
        pb_collect_link_id TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        prompt_schema_json TEXT NOT NULL DEFAULT '[]',
        target_folder_id TEXT,
        status TEXT NOT NULL DEFAULT 'open',
        max_submissions INTEGER NOT NULL DEFAULT 1,
        submission_count INTEGER NOT NULL DEFAULT 0,
        auto_revoke_on_fulfilled INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        revoked_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 13. data_request_submissions
    "CREATE TABLE IF NOT EXISTS data_request_submissions (
        id TEXT PRIMARY KEY NOT NULL,
        request_id TEXT NOT NULL DEFAULT '',
        pb_submission_id TEXT NOT NULL DEFAULT '',
        responder_label TEXT,
        payload_secret BLOB NOT NULL DEFAULT X'',
        attachment_ref BLOB,
        imported_item_id TEXT,
        received_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // 14. activity_events (strictly metadata-only, zero secrets)
    "CREATE TABLE IF NOT EXISTS activity_events (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT,
        action TEXT NOT NULL DEFAULT '',
        actor_device_id TEXT NOT NULL DEFAULT '',
        detail_json TEXT NOT NULL DEFAULT '{}',
        occurred_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    // Non-unique secondary indexes (zero UNIQUE, zero secret columns)
    "CREATE INDEX IF NOT EXISTS idx_vault_items_folder ON vault_items (folder_id)",
    "CREATE INDEX IF NOT EXISTS idx_vault_items_trashed ON vault_items (trashed_at_ms)",
    "CREATE INDEX IF NOT EXISTS idx_item_custom_fields_item ON item_custom_fields (item_id, sort_order)",
    "CREATE INDEX IF NOT EXISTS idx_item_uris_item ON item_uris (item_id, sort_order)",
    "CREATE INDEX IF NOT EXISTS idx_item_uris_domain ON item_uris (registered_domain)",
    "CREATE INDEX IF NOT EXISTS idx_item_passkeys_item ON item_passkeys (item_id)",
    "CREATE INDEX IF NOT EXISTS idx_item_passkeys_rp ON item_passkeys (rp_id)",
    "CREATE INDEX IF NOT EXISTS idx_item_attachments_item ON item_attachments (item_id)",
    "CREATE INDEX IF NOT EXISTS idx_item_tags_tag ON item_tags (tag_id)",
    "CREATE INDEX IF NOT EXISTS idx_sends_status ON sends (status)",
    "CREATE INDEX IF NOT EXISTS idx_data_requests_status ON data_requests (status)",
    "CREATE INDEX IF NOT EXISTS idx_data_request_submissions_req ON data_request_submissions (request_id)",
    "CREATE INDEX IF NOT EXISTS idx_activity_events_time ON activity_events (occurred_at_ms)",
];

/// Build the declared [`TableMergeRules`] for `table`.
///
/// Columns not listed default to [`ColumnMergeRule::Lww`].
pub fn merge_rules_for_table(table: &str) -> Result<TableMergeRules, StoreError> {
    let mut rules = TableMergeRules::default();
    let declare = |rules: &mut TableMergeRules, col: &str, rule: ColumnMergeRule| {
        rules
            .declare(col, rule)
            .map_err(|err| StoreError::Schema(format!("{table}.{col} merge rule invalid: {err}")))
    };

    match table {
        "vault_meta" => {
            let rank = RankTable::new(["standard", "cnsa_2_0"]).map_err(|err| {
                StoreError::Schema(format!("vault_meta.security_level rank table: {err}"))
            })?;
            declare(&mut rules, "security_level", ColumnMergeRule::Ranked(rank))?;
        }
        "vault_items" => {
            declare(&mut rules, "use_count", ColumnMergeRule::Counter)?;
            declare(&mut rules, "last_used_at_ms", ColumnMergeRule::Max)?;
            declare(&mut rules, "password_changed_at_ms", ColumnMergeRule::Max)?;
        }
        "item_passkeys" => {
            declare(&mut rules, "sign_count", ColumnMergeRule::Max)?;
            declare(&mut rules, "last_used_at_ms", ColumnMergeRule::Max)?;
        }
        "sends" => {
            let rank = RankTable::new(["active", "expired", "revoked"])
                .map_err(|err| StoreError::Schema(format!("sends.status rank table: {err}")))?;
            declare(&mut rules, "status", ColumnMergeRule::Ranked(rank))?;
            declare(&mut rules, "revoked_at_ms", ColumnMergeRule::Max)?;
        }
        "data_requests" => {
            let rank =
                RankTable::new(["open", "fulfilled", "expired", "revoked"]).map_err(|err| {
                    StoreError::Schema(format!("data_requests.status rank table: {err}"))
                })?;
            declare(&mut rules, "status", ColumnMergeRule::Ranked(rank))?;
            declare(&mut rules, "submission_count", ColumnMergeRule::Counter)?;
            declare(&mut rules, "revoked_at_ms", ColumnMergeRule::Max)?;
        }
        _ => {}
    }

    Ok(rules)
}

/// Build the [`BlobColumnSettings`] for the given [`VaultProfile`].
///
/// Always uses [`BlobStorageMode::Sealed`] with `inline_threshold: None`.
#[must_use]
pub fn blob_settings_for_profile(profile: VaultProfile) -> BlobColumnSettings {
    let fetch = match profile {
        VaultProfile::Desktop => BlobFetchPolicy::Eager,
        VaultProfile::Mobile => BlobFetchPolicy::OnDemand {
            cache_budget_bytes: MOBILE_BLOB_CACHE_BUDGET_BYTES,
        },
    };
    BlobColumnSettings {
        fetch,
        storage: BlobStorageMode::Sealed,
        inline_threshold: None,
    }
}

/// Steady-state SQLite pragmas for `VaultProfile::Mobile`.
///
/// On iOS/Android, also sets `PRAGMA temp_store = FILE` to stay inside strict 30 MiB AutoFill
/// extension Jetsam limits. On desktop OSes (including Windows NTFS, where temp files trigger
/// antivirus scanning), keeping transient B-trees in memory avoids multi-second stalls while
/// preserving the 64 KiB page-cache bound.
#[cfg(any(target_os = "ios", target_os = "android"))]
const MOBILE_STEADY_PRAGMAS: &str = "PRAGMA cache_size = -64; PRAGMA mmap_size = 0; PRAGMA temp_store = FILE; PRAGMA shrink_memory;";
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const MOBILE_STEADY_PRAGMAS: &str =
    "PRAGMA cache_size = -64; PRAGMA mmap_size = 0; PRAGMA shrink_memory;";

/// Enforce steady-state `VaultProfile::Mobile` SQLite memory limits and trim page buffers.
pub(crate) fn apply_mobile_steady_pragmas(
    db: &privatebase::sync_engine::SyncedDatabase,
) -> Result<(), StoreError> {
    db.with_connection(|conn| {
        conn.execute_batch(MOBILE_STEADY_PRAGMAS)
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
    })
    .map_err(|err| StoreError::Schema(err.to_string()))
}

/// Idempotently initialize all 14 Arxiph tables, register them with CRDT merge rules,
/// declare secret columns, configure per-column history depths, and set sealed blob column
/// policies.
pub fn initialize_schema(pb: &PrivateBase, profile: VaultProfile) -> Result<(), StoreError> {
    initialize_schema_with_cache(pb, profile, profile == VaultProfile::Mobile)
}

/// Same as [`initialize_schema`], with explicit control over whether to apply the 64 KiB
/// AutoFill-extension page cache cap (`low_memory_cache = true`, used by local-only mobile
/// extensions under iOS's 30 MiB Jetsam ceiling) vs. a bounded 2 MiB cache for full synced
/// mobile apps so background parked-update draining does not thrash encrypted SQLite pages.
pub(crate) fn initialize_schema_with_cache(
    pb: &PrivateBase,
    profile: VaultProfile,
    low_memory_cache: bool,
) -> Result<(), StoreError> {
    // 0. Bound SQLite page cache on mobile profiles:
    // - Local-only mobile extensions (iOS AutoFill, 30 MiB Jetsam limit): disable mmap right away
    //   and defer the 64 KiB page-cache cap until step 6 / fast-path return so one-time initial
    //   DDL does not thrash 16-page cache spills.
    // - Synced mobile apps: 2 MiB bounded cache with mmap disabled so multi-batch background
    //   parked-update draining does not thrash encrypted WAL pages on a 16-page cache.
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    if low_memory_cache {
        db.with_connection(|conn| {
            conn.execute_batch("PRAGMA mmap_size = 0;")
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
        })
        .map_err(|err| StoreError::Schema(err.to_string()))?;
    } else if profile == VaultProfile::Mobile {
        db.with_connection(|conn| {
            conn.execute_batch("PRAGMA cache_size = -2048; PRAGMA mmap_size = 0;")
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
        })
        .map_err(|err| StoreError::Schema(err.to_string()))?;
    }

    if schema_already_initialized(&db, profile) {
        if low_memory_cache {
            apply_mobile_steady_pragmas(&db)?;
        }
        return Ok(());
    }

    // Bound transient page cache during one-time DDL creation on low-memory mobile extensions
    // (1 MiB) without forcing 64 KiB cache-spill churn across ~100 initial DDL/trigger statements;
    // step 6 immediately tightens to the 64 KiB AutoFill budget and shrinks memory before return.
    if low_memory_cache {
        db.with_connection(|conn| {
            conn.execute_batch("PRAGMA cache_size = -1024; PRAGMA mmap_size = 0;")
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
        })
        .map_err(|err| StoreError::Schema(err.to_string()))?;
    }

    // 0b. On first-ever schema initialization (or upgrade), ensure Private Base's lazily created
    // share/request link tables exist so subsequent sync never parks rows for them. On normal
    // unlocks of an already-initialized vault (fast path above), link-table healing and parked
    // replay run asynchronously in `ParkDrainCoordinator` off the unlock critical path.
    #[cfg(feature = "sync")]
    ensure_private_base_link_tables(&db)?;

    // 1a. Migrate legacy or `singleton`-PK `vault_meta` schemas before DDL/trigger/sync setup.
    let vault_meta_rebuilt = migrate_vault_meta_schema(&db)?;

    // 1. Create tables and non-unique indexes in a single atomic transaction (avoids 31 separate
    // WAL fsyncs on fresh vault creation).
    db.with_connection(|conn| {
        let mut batch = String::from("BEGIN IMMEDIATE;\n");
        for ddl in SCHEMA_DDL {
            batch.push_str(ddl);
            batch.push_str(";\n");
        }
        batch.push_str("COMMIT;");
        conn.execute_batch(&batch)
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
    })
    .map_err(|err| StoreError::Schema(err.to_string()))?;

    // 1b. Enforce `vault_meta` singleton row count & non-empty `vault_id` at SQLite level,
    //     replacing any stale `NEW.singleton` trigger left behind by builds from `35bef6c`..`c175165`.
    ensure_vault_meta_singleton_trigger(&db)?;

    // 2. Register all 14 tables with Private Base CRDT change capture and explicit merge rules.
    let sync_opts = SyncTableOptions::default();
    for &table in SYNCED_TABLES {
        let rules = merge_rules_for_table(table)?;
        db.sync_table_with_rules(table, &sync_opts, &rules)
            .map_err(StoreError::from_privatebase)?;
    }
    if vault_meta_rebuilt {
        rebuild_reconcile_feed_if_initialized(&db)?;
    }

    // 3. Declare all secret columns (idempotent).
    for &(table, col) in SECRET_COLUMNS {
        pb.declare_secret_column(table, col)
            .map_err(StoreError::from_privatebase)?;
    }

    // 4. Configure per-column value history retention depths (idempotent).
    for &(table, col, depth) in COLUMN_HISTORY_DEPTHS {
        pb.set_column_history_depth(table, col, depth)
            .map_err(StoreError::from_privatebase)?;
    }

    // 5. Configure sealed blob policies on all blob-reference columns.
    let blob_settings = blob_settings_for_profile(profile);
    for &(table, col) in BLOB_COLUMNS {
        pb.set_blob_policy(table, col, &blob_settings)
            .map_err(StoreError::from_privatebase)?;
    }

    // 5a. Account-wide master password envelope & participant/handoff tables.
    crate::account_password::ensure_schema(pb)?;
    crate::key_handoffs::ensure_schema(pb)?;

    // 5b. Register the feature tables (Travel Mode policies, Emergency Access grants) at every
    // open so remote rows are applied immediately instead of parking until the feature view
    // is first opened; registration also replays rows parked by earlier builds.
    #[cfg(feature = "full")]
    {
        crate::travel::ensure_schema(pb)?;
        crate::emergency::ensure_schema(pb)?;
        crate::contacts::schema::ensure_schema(pb)?;
    }

    // 6. Enforce the tight AutoFill page-cache and temp-store limits and release transient
    // DDL/schema-init SQLite page buffers immediately on low-memory mobile extensions.
    if low_memory_cache {
        apply_mobile_steady_pragmas(&db)?;
    }

    Ok(())
}

/// Feature tables registered by [`initialize_schema`] in `full` builds, in addition to
/// [`SYNCED_TABLES`].
#[cfg(feature = "full")]
pub const FEATURE_SYNCED_TABLES: &[&str] = &[
    crate::account_password::ACCOUNT_PASSWORD_TABLE,
    crate::key_handoffs::VAULT_KEY_PARTICIPANTS_TABLE,
    crate::key_handoffs::VAULT_KEY_HANDOFFS_TABLE,
    "travel_mode_policies",
    "emergency_access_grants",
    crate::contacts::types::CONTACT_LABELS_TABLE,
    crate::contacts::types::CONTACT_DELIVERIES_TABLE,
];
/// Extra tables registered by [`initialize_schema`] outside `full` builds.
#[cfg(not(feature = "full"))]
pub const FEATURE_SYNCED_TABLES: &[&str] = &[
    crate::account_password::ACCOUNT_PASSWORD_TABLE,
    crate::key_handoffs::VAULT_KEY_PARTICIPANTS_TABLE,
    crate::key_handoffs::VAULT_KEY_HANDOFFS_TABLE,
];

/// Create and register Private Base's lazily created link tables (`privatebase_links`,
/// `privatebase_link_members`, `privatebase_request_links`, …) and replay remote changes that
/// parked before they existed.
///
/// Private Base before rev 2f333fb3 created these synced tables only when this device first
/// creates or publishes a link (`sync_engine::links::registry::ensure_link_tables`). A device
/// that joined an account whose other devices already made Sends or Request links therefore
/// receives changes for a table it does not have: every column change parks in
/// `_privatebase_parked` and is reported as `ParkedNewerFormat`. `ensure_link_tables` registers
/// through the raw capture `sync_table`, which does not replay parked changes, so they stayed
/// parked forever. Registering up front (before the first sync applies anything) avoids
/// parking; re-registering through `SyncedDatabase::sync_table` replays what already parked.
/// Since 2f333fb3 Private Base registers them itself at open/join and replays parked changes
/// (reporting leftovers as `ParkedUnknownTable`); this stays as an idempotent safety net.
#[cfg(feature = "sync")]
pub fn ensure_private_base_link_tables(
    db: &privatebase::sync_engine::SyncedDatabase,
) -> Result<(), StoreError> {
    use privatebase::sync_engine::links::registry::ensure_link_tables;
    use privatebase::sync_engine::links::request::registry::ensure_request_link_tables;

    let parked_for_links = db
        .with_connection(|conn| {
            ensure_link_tables(conn)?;
            ensure_request_link_tables(conn)?;
            let parked_table: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_privatebase_parked'",
                [],
                |row| row.get(0),
            )?;
            if parked_table == 0 {
                return Ok(0_i64);
            }
            let parked: i64 = conn.query_row(
                "SELECT COUNT(*) FROM _privatebase_parked WHERE table_name LIKE 'privatebase\\_%link%' ESCAPE '\\'",
                [],
                |row| row.get(0),
            )?;
            Ok(parked)
        })
        .map_err(StoreError::from_privatebase)?;
    if parked_for_links > 0 {
        // Same options `ensure_link_tables` registered with; `SyncedDatabase::sync_table` is
        // idempotent and replays every eligible parked change, then notifies subscribers.
        let mut opts = SyncTableOptions::default();
        opts.column_types
            .insert("opens".to_owned(), crdt_merge::ColumnType::Counter);
        db.sync_table("privatebase_links", &opts)
            .map_err(StoreError::from_privatebase)?;
    }
    Ok(())
}

/// Local-only (never synced) tables created by [`initialize_schema`] in `full` builds.
#[cfg(feature = "full")]
const LOCAL_ONLY_TABLES: &[&str] = &[
    crate::key_handoffs::LOCAL_SIGNING_KEYS_TABLE,
    "_arxiph_dismissed_offers",
    "_arxiph_handle_takeovers",
];
/// Local-only (never synced) tables created by [`initialize_schema`] outside `full` builds.
#[cfg(not(feature = "full"))]
const LOCAL_ONLY_TABLES: &[&str] = &[crate::key_handoffs::LOCAL_SIGNING_KEYS_TABLE];

/// Fast read-only check verifying that an existing vault already completed all 5 steps of
/// [`initialize_schema`] (all tables exist, `vault_meta` has the current schema and singleton
/// trigger, all synced/feature tables are registered, and every blob column already carries the
/// exact policy for `profile`). Avoids 60+ redundant DDL, CRDT trigger, secret-column, history,
/// parked-replay, and policy writes on every unlock (both Desktop and Mobile).
fn schema_already_initialized(
    db: &privatebase::sync_engine::SyncedDatabase,
    profile: VaultProfile,
) -> bool {
    // All synced, feature, and local-only tables must exist.
    let expected_tables: Vec<&str> = SYNCED_TABLES
        .iter()
        .chain(FEATURE_SYNCED_TABLES)
        .chain(LOCAL_ONLY_TABLES)
        .copied()
        .collect();
    let tables_ok = db
        .with_connection(|conn| {
            let mut present = 0_usize;
            for &table in &expected_tables {
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                        [table],
                        |row| row.get(0),
                    )
                    .map_err(|err| {
                        privatebase::SyncEngineError::InvalidArgument(err.to_string())
                    })?;
                if exists == 1 {
                    present += 1;
                }
            }
            Ok(present == expected_tables.len())
        })
        .unwrap_or(false);
    let synced_ok = db.list_synced_tables().is_ok_and(|registered| {
        SYNCED_TABLES
            .iter()
            .chain(FEATURE_SYNCED_TABLES)
            .all(|table| registered.iter().any(|info| info.table_name == *table))
    });
    if !synced_ok {
        return false;
    }
    if !tables_ok || !vault_meta_schema_is_current(db) {
        return false;
    }

    let expected_blob = blob_settings_for_profile(profile);
    let Ok(policies) = db.blob_policies() else {
        return false;
    };
    BLOB_COLUMNS.iter().all(|&(table, col)| {
        policies.iter().any(|(t, c, s)| {
            t == table
                && c == col
                && s.fetch == expected_blob.fetch
                && s.storage == expected_blob.storage
                && s.inline_threshold == expected_blob.inline_threshold
        })
    })
}

struct VaultMetaSchemaState {
    table_exists: bool,
    pk_columns: Vec<String>,
    has_singleton: bool,
    has_security_level: bool,
    trigger_sql: Option<String>,
}

fn inspect_vault_meta_schema(
    db: &privatebase::sync_engine::SyncedDatabase,
) -> Result<VaultMetaSchemaState, StoreError> {
    db.with_connection(|conn| {
        let mut stmt = conn
            .prepare("PRAGMA table_info(vault_meta)")
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
        let cols = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
            })
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
        let mut table_exists = false;
        let mut pk_pairs: Vec<(i64, String)> = Vec::new();
        let mut has_singleton = false;
        let mut has_security_level = false;
        for col in cols {
            table_exists = true;
            let (name, pk) =
                col.map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
            if pk > 0 {
                pk_pairs.push((pk, name.clone()));
            }
            if name == "singleton" {
                has_singleton = true;
            } else if name == "security_level" {
                has_security_level = true;
            }
        }
        pk_pairs.sort_by_key(|(pk, _)| *pk);
        let pk_columns: Vec<String> = pk_pairs.into_iter().map(|(_, name)| name).collect();

        let mut trig_stmt = conn
            .prepare("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1")
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
        let mut trig_rows = trig_stmt
            .query([VAULT_META_SINGLETON_TRIGGER_NAME])
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
        let trigger_sql = match trig_rows
            .next()
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?
        {
            Some(row) => row
                .get::<_, Option<String>>(0)
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?,
            None => None,
        };

        Ok(VaultMetaSchemaState {
            table_exists,
            pk_columns,
            has_singleton,
            has_security_level,
            trigger_sql,
        })
    })
    .map_err(|err| StoreError::Schema(format!("inspect vault_meta schema: {err}")))
}

fn canonicalize_trigger_sql(sql: &str) -> String {
    let collapsed = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_end_matches(';').trim_end();
    const PREFIX: &str = "CREATE TRIGGER IF NOT EXISTS ";
    if let Some(rest) = trimmed
        .get(..PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(PREFIX))
        .and_then(|_| trimmed.get(PREFIX.len()..))
    {
        format!("CREATE TRIGGER {rest}")
    } else {
        trimmed.to_owned()
    }
}

fn vault_meta_trigger_is_current(trigger_sql: Option<&str>) -> bool {
    let Some(observed) = trigger_sql else {
        return false;
    };
    canonicalize_trigger_sql(observed) == canonicalize_trigger_sql(VAULT_META_SINGLETON_TRIGGER_DDL)
}

fn vault_meta_schema_is_current(db: &privatebase::sync_engine::SyncedDatabase) -> bool {
    let Ok(state) = inspect_vault_meta_schema(db) else {
        return false;
    };
    state.table_exists
        && !state.has_singleton
        && state.has_security_level
        && state.pk_columns == ["vault_id"]
        && vault_meta_trigger_is_current(state.trigger_sql.as_deref())
}

/// Idempotently migrate existing `vault_meta` tables to the canonical `vault_id`-PK schema:
///
/// - **Pre-`35bef6c` vaults** (`vault_id` PK, no `singleton` column): preserved in place with
///   zero PK rewrite or `_privatebase_clock` disruption. If created before `security_level`
///   existed, adds `security_level TEXT NOT NULL DEFAULT 'standard'` via M09
///   `add_synced_column` (when already synced) or `ALTER TABLE`.
/// - **Vaults created on `35bef6c`..`c175165`** (`singleton` PK): if more than one row exists,
///   fails closed without guessing which row to keep; otherwise unsyncs `vault_meta`, atomically
///   rebuilds it back to `vault_id TEXT PRIMARY KEY NOT NULL` preserving the single row, and
///   returns `Ok(true)` so the caller rebuilds `ReconcileFeed` after re-registering sync.
fn migrate_vault_meta_schema(
    db: &privatebase::sync_engine::SyncedDatabase,
) -> Result<bool, StoreError> {
    let state = inspect_vault_meta_schema(db)?;
    if !state.table_exists {
        return Ok(false);
    }

    if state.has_singleton {
        let row_check = db
            .with_connection(|conn| {
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM vault_meta", [], |row| row.get(0))
                    .map_err(|err| {
                        privatebase::SyncEngineError::InvalidArgument(err.to_string())
                    })?;
                if count > 1 {
                    return Ok((count, None));
                }
                if count == 1 {
                    let vid: String = conn
                        .query_row("SELECT vault_id FROM vault_meta LIMIT 1", [], |row| {
                            row.get(0)
                        })
                        .map_err(|err| {
                            privatebase::SyncEngineError::InvalidArgument(err.to_string())
                        })?;
                    return Ok((count, Some(vid)));
                }
                Ok((0, None))
            })
            .map_err(|err| StoreError::Schema(format!("inspect vault_meta rows: {err}")))?;

        if row_check.0 > 1 {
            return Err(StoreError::Schema(format!(
                "vault_meta must contain a single singleton row, found {}",
                row_check.0
            )));
        }
        if let Some(ref vid) = row_check.1
            && vid.trim().is_empty()
        {
            return Err(StoreError::Schema(
                "vault_meta.vault_id is empty and cannot be migrated".to_owned(),
            ));
        }

        // Drop the `NEW.singleton` trigger and cleanly unsync before rebuilding the PK.
        db.with_connection(|conn| {
            conn.execute_batch(&format!(
                "DROP TRIGGER IF EXISTS {VAULT_META_SINGLETON_TRIGGER_NAME};"
            ))
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
        })
        .map_err(|err| StoreError::Schema(format!("drop vault_meta singleton trigger: {err}")))?;

        let is_synced = db
            .list_synced_tables()
            .map_err(StoreError::from_privatebase)?
            .iter()
            .any(|info| info.table_name == "vault_meta");
        if is_synced {
            db.unsync_table("vault_meta")
                .map_err(StoreError::from_privatebase)?;
        }

        let security_level_expr = if state.has_security_level {
            "security_level"
        } else {
            "'standard'"
        };
        let rebuild_sql = format!(
            "SAVEPOINT _arxiph_migrate_vault_meta;
             DROP TABLE IF EXISTS _arxiph_vault_meta_migrated;
             CREATE TABLE _arxiph_vault_meta_migrated (
                 vault_id TEXT PRIMARY KEY NOT NULL,
                 vault_name TEXT NOT NULL DEFAULT '',
                 vault_item_key BLOB NOT NULL DEFAULT X'',
                 key_version INTEGER NOT NULL DEFAULT 1,
                 security_level TEXT NOT NULL DEFAULT 'cnsa_2_0',
                 created_at_ms INTEGER NOT NULL DEFAULT 0,
                 updated_at_ms INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO _arxiph_vault_meta_migrated (
                 vault_id, vault_name, vault_item_key, key_version,
                 security_level, created_at_ms, updated_at_ms
             )
             SELECT
                 vault_id, vault_name, vault_item_key, key_version,
                 {security_level_expr}, created_at_ms, updated_at_ms
             FROM vault_meta;
             DROP TABLE vault_meta;
             ALTER TABLE _arxiph_vault_meta_migrated RENAME TO vault_meta;
             RELEASE SAVEPOINT _arxiph_migrate_vault_meta;"
        );
        db.with_connection(|conn| {
            if let Err(err) = conn.execute_batch(&rebuild_sql) {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT _arxiph_migrate_vault_meta; \
                     RELEASE SAVEPOINT _arxiph_migrate_vault_meta;",
                );
                return Err(privatebase::SyncEngineError::InvalidArgument(
                    err.to_string(),
                ));
            }
            Ok(())
        })
        .map_err(|err| StoreError::Schema(format!("migrate singleton vault_meta: {err}")))?;

        return Ok(true);
    }

    if !state.has_security_level {
        // Drop any stray `NEW.singleton` trigger before altering the table.
        if state.trigger_sql.is_some()
            && !vault_meta_trigger_is_current(state.trigger_sql.as_deref())
        {
            db.with_connection(|conn| {
                conn.execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS {VAULT_META_SINGLETON_TRIGGER_NAME};"
                ))
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
            })
            .map_err(|err| {
                StoreError::Schema(format!(
                    "drop stale vault_meta trigger before upgrade: {err}"
                ))
            })?;
        }

        let is_synced = db
            .list_synced_tables()
            .map_err(StoreError::from_privatebase)?
            .iter()
            .any(|info| info.table_name == "vault_meta");
        db.with_connection(|conn| {
            if is_synced {
                sqlite_change_capture::add_synced_column(
                    conn,
                    "vault_meta",
                    "security_level",
                    "TEXT NOT NULL DEFAULT 'standard'",
                    crdt_merge::ColumnType::Lww,
                    crdt_merge::FormatVersion::default(),
                )
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
            } else {
                conn.execute(
                    "ALTER TABLE vault_meta ADD COLUMN security_level TEXT NOT NULL DEFAULT 'standard'",
                    [],
                )
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
            }
            Ok(())
        })
        .map_err(|err| StoreError::Schema(format!("upgrade vault_meta.security_level: {err}")))?;
    }

    Ok(false)
}

fn ensure_vault_meta_singleton_trigger(
    db: &privatebase::sync_engine::SyncedDatabase,
) -> Result<(), StoreError> {
    let state = inspect_vault_meta_schema(db)?;
    if vault_meta_trigger_is_current(state.trigger_sql.as_deref()) {
        return Ok(());
    }
    db.with_connection(|conn| {
        conn.execute_batch(&format!(
            "DROP TRIGGER IF EXISTS {VAULT_META_SINGLETON_TRIGGER_NAME};\n{VAULT_META_SINGLETON_TRIGGER_DDL}"
        ))
        .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
    })
    .map_err(|err| StoreError::Schema(format!("install vault_meta singleton trigger: {err}")))
}

fn rebuild_reconcile_feed_if_initialized(
    db: &privatebase::sync_engine::SyncedDatabase,
) -> Result<(), StoreError> {
    db.with_connection(|conn| {
        let feed_initialized: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'privatebase_reconcile_feed_meta')",
                [],
                |row| row.get(0),
            )
            .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))?;
        if feed_initialized {
            let _ = privatebase::sync_engine::ReconcileFeed::rebuild_from_clock(conn)?;
        }
        Ok(())
    })
    .map_err(StoreError::from_privatebase)
}

/// Run [`sqlite_change_capture::validate_table_for_sync`] against every one of the 14 synced
/// Arxiph tables, returning the validated schema descriptors or the first schema violation.
pub fn validate_all_synced_tables(
    pb: &PrivateBase,
) -> Result<Vec<sqlite_change_capture::ValidatedTableSchema>, StoreError> {
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    db.with_connection(|conn| {
        let mut validated = Vec::with_capacity(SYNCED_TABLES.len());
        for &table in SYNCED_TABLES {
            let info =
                sqlite_change_capture::validate_table_for_sync(conn, table).map_err(|err| {
                    privatebase::SyncEngineError::InvalidArgument(format!("{table}: {err}"))
                })?;
            validated.push(info);
        }
        Ok(validated)
    })
    .map_err(|err| StoreError::Schema(err.to_string()))
}
