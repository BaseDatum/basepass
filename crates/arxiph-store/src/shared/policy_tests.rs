// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::Path;

use super::*;

#[test]
fn allowlist_excludes_all_sensitive_personal_and_link_tables() {
    assert_eq!(SHARED_VAULT_ALLOWED_TABLES.len(), 9);
    for forbidden in [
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
    ] {
        assert!(
            !is_allowed_shared_vault_table(forbidden),
            "forbidden table '{forbidden}' must not be in SHARED_VAULT_ALLOWED_TABLES"
        );
    }
}

#[test]
fn build_target_uses_explicit_tables_and_refuses_personal_db() {
    let target = build_shared_vault_target("team_vault").expect("valid team db");
    match target {
        ShareTarget::Tables { database, tables } => {
            assert_eq!(database, "team_vault");
            assert_eq!(tables, SHARED_VAULT_ALLOWED_TABLES);
        }
        other => panic!("expected ShareTarget::Tables, got {other:?}"),
    }

    for bad in ["", "   ", "personal", "personal.db", "PERSONAL.DB"] {
        assert!(
            matches!(
                build_shared_vault_target(bad),
                Err(StoreError::Validation(_))
            ),
            "expected refusal for database name '{bad}'"
        );
    }
}

#[test]
fn harden_share_options_enforces_least_privilege_and_fails_closed() {
    let hardened = harden_share_options(ShareOptions::role(Role::Viewer))
        .expect("viewer share options must harden cleanly");
    assert_eq!(hardened.mode, ShareMode::Read);
    assert_eq!(hardened.writers.get("vault_meta"), Some(&Writers::Owner));
    for &table in SHARED_VAULT_ITEM_TABLES {
        assert_eq!(hardened.writers.get(table), Some(&Writers::Editor));
    }
    assert_eq!(hardened.writers.len(), SHARED_VAULT_ALLOWED_TABLES.len());

    // Stricter caller rules on item tables are preserved.
    let mut stricter = ShareOptions::role(Role::Editor);
    stricter
        .writers
        .insert("folders".to_owned(), Writers::Admin);
    let hardened_strict = harden_share_options(stricter).expect("stricter rule allowed");
    assert_eq!(
        hardened_strict.writers.get("folders"),
        Some(&Writers::Admin)
    );
    assert_eq!(
        hardened_strict.writers.get("vault_meta"),
        Some(&Writers::Owner)
    );

    // Loosening vault_meta or using case-variants must fail closed.
    for bad_rule in [Writers::Editor, Writers::Author, Writers::Admin] {
        let mut opts = ShareOptions::role(Role::Editor);
        opts.writers.insert("vault_meta".to_owned(), bad_rule);
        assert!(matches!(
            harden_share_options(opts),
            Err(StoreError::Validation(_))
        ));
    }
    let mut upper = ShareOptions::role(Role::Editor);
    upper
        .writers
        .insert("VAULT_META".to_owned(), Writers::Owner);
    assert!(matches!(
        harden_share_options(upper),
        Err(StoreError::Validation(_))
    ));

    // Excluded tables in writers, readers, or custom roles must fail closed.
    for forbidden in [
        "account_password_envelope",
        "emergency_access_grants",
        "activity_events",
        "privatebase_request_links",
    ] {
        let mut opts_w = ShareOptions::role(Role::Editor);
        opts_w.writers.insert(forbidden.to_owned(), Writers::Admin);
        assert!(matches!(
            harden_share_options(opts_w),
            Err(StoreError::Validation(_))
        ));

        let mut opts_r = ShareOptions::role(Role::Editor);
        opts_r.readers.insert(forbidden.to_owned(), Role::Admin);
        assert!(matches!(
            harden_share_options(opts_r),
            Err(StoreError::Validation(_))
        ));

        let mut opts_role = ShareOptions::role(Role::Editor);
        opts_role
            .roles
            .insert("custom".to_owned(), vec![forbidden.to_owned()]);
        assert!(matches!(
            harden_share_options(opts_role),
            Err(StoreError::Validation(_))
        ));
    }

    // Custom role targeting vault_meta or allow_outside_refs must fail closed.
    let mut meta_role = ShareOptions::role(Role::Editor);
    meta_role
        .roles
        .insert("hijack".to_owned(), vec!["vault_meta".to_owned()]);
    assert!(matches!(
        harden_share_options(meta_role),
        Err(StoreError::Validation(_))
    ));

    let mut outside = ShareOptions::role(Role::Editor);
    outside.allow_outside_refs = true;
    assert!(matches!(
        harden_share_options(outside),
        Err(StoreError::Validation(_))
    ));
}

#[test]
fn validate_permissions_change_rejects_loosening_vault_meta_and_excluded_tables() {
    assert!(
        validate_permissions_change(
            &PermissionsChange::default()
                .writers("folders", Writers::Admin)
                .define_role("tagger", ["tags", "item_tags"]),
        )
        .is_ok()
    );
    assert!(
        validate_permissions_change(
            &PermissionsChange::default().writers("vault_meta", Writers::Owner),
        )
        .is_ok()
    );
    assert!(matches!(
        validate_permissions_change(
            &PermissionsChange::default().writers("vault_meta", Writers::Admin),
        ),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        validate_permissions_change(
            &PermissionsChange::default().writers("account_password_envelope", Writers::Editor),
        ),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        validate_permissions_change(
            &PermissionsChange::default().define_role("auditor", ["activity_events"]),
        ),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        validate_permissions_change(
            &PermissionsChange::default().define_role("meta_writer", ["vault_meta"]),
        ),
        Err(StoreError::Validation(_))
    ));
}

#[test]
fn validate_accept_destination_rejects_personal_targets() {
    assert!(
        validate_accept_destination(&AcceptShareDestination::database("team_vault")).is_ok()
    );
    for bad in ["", "  ", "personal", "personal.db", "PERSONAL.DB"] {
        assert!(matches!(
            validate_accept_destination(&AcceptShareDestination::database(bad)),
            Err(StoreError::Validation(_))
        ));
    }
    assert!(matches!(
        validate_accept_destination(&AcceptShareDestination::path("/tmp/personal.db")),
        Err(StoreError::Validation(_))
    ));
}

#[test]
fn allocate_shared_vault_db_path_never_targets_personal_db() {
    let base = Path::new("/tmp/arxiph-test");
    for name in [
        "Engineering Ops",
        "personal",
        "personal.db",
        "../../personal.db",
    ] {
        let path = allocate_shared_vault_db_path(base, name).expect("allocate path");
        assert!(path.starts_with(base.join(SHARED_VAULTS_SUBDIR)));
        assert!(!is_personal_vault_path(&path));
        assert_eq!(path.extension().and_then(|s| s.to_str()), Some("db"));
    }
    assert!(matches!(
        allocate_shared_vault_db_path(base, "   "),
        Err(StoreError::Validation(_))
    ));
}
