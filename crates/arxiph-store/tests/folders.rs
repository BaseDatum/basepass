// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Folder create / rename / delete: names are unique (trimmed, case-insensitive), every action
//! targets one folder id (folders that already share a name stay manageable one by one), and a
//! delete removes the folder row for real while every item in it is kept and unfiled.

use arxiph_core::ItemType;
use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::{Folder, ItemContent, ItemMetadata, ItemPayload, VaultItem};
use arxiph_store::{
    ArxiphVault, ItemFilter, StoreError, VaultOpenOptions, VaultProfile, VaultStore as _,
};
use privatebase::{LockConfig, Options, QueryRowExt as _, QuickstartKeystore};
use tempfile::TempDir;

const T0: u64 = 1_798_761_600_000;

async fn open_offline_vault(tmp: &TempDir) -> ArxiphVault {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    let opts = VaultOpenOptions::new("Personal")
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb_opts);
    ArxiphVault::open(tmp.path().join("folders.db"), opts)
        .await
        .expect("open offline vault")
}

fn names(folders: &[Folder]) -> Vec<&str> {
    let mut out: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    out.sort_unstable();
    out
}

fn folder_rows(vault: &ArxiphVault, id: FolderId) -> i64 {
    vault
        .privatebase()
        .query(
            "SELECT count(*) FROM folders WHERE id = ?1",
            (id.to_string(),),
        )
        .expect("count")
        .rows
        .first()
        .and_then(|r| r.as_i64(0))
        .expect("count value")
}

async fn put_login(vault: &ArxiphVault, seed: u8, folder: Option<FolderId>) -> ItemId {
    let id = ItemId::new_v7(T0 + u64::from(seed), [seed; 10]);
    let mut meta = ItemMetadata::new(id, vault.vault_id(), ItemType::Login, "Login", T0);
    meta.folder_id = folder;
    let item = VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::default())))
        .expect("valid login");
    vault.put_item(&item, T0).await.expect("put item");
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_and_rename_refuse_duplicate_names_case_insensitively() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_offline_vault(&tmp).await;

    let work = vault.create_folder("  Work  ", T0).expect("create Work");
    assert_eq!(work.name, "Work", "stored trimmed");
    let home = vault.create_folder("Home", T0 + 1).expect("create Home");

    for dup in ["Work", "work", " WORK ", "wOrK\t"] {
        let err = vault
            .create_folder(dup, T0 + 2)
            .expect_err("duplicate refused");
        assert!(
            matches!(&err, StoreError::Validation(msg) if msg.contains("already exists")),
            "{dup:?}: {err}"
        );
    }
    assert!(matches!(
        vault.create_folder("   ", T0 + 2),
        Err(StoreError::Validation(_))
    ));
    assert_eq!(
        names(&vault.list_folders().await.expect("list")),
        ["Home", "Work"]
    );

    // Renaming onto another folder's name is refused; a case-only change of its own is fine.
    assert!(matches!(
        vault.rename_folder(home.id, "work", T0 + 3),
        Err(StoreError::Validation(_))
    ));
    let renamed = vault
        .rename_folder(work.id, "WORK", T0 + 4)
        .expect("case change");
    assert_eq!((renamed.id, renamed.name.as_str()), (work.id, "WORK"));
    assert_eq!(
        names(&vault.list_folders().await.expect("list")),
        ["Home", "WORK"]
    );

    assert!(matches!(
        vault.rename_folder(FolderId::new_v7(T0, [9; 10]), "Gone", T0 + 5),
        Err(StoreError::NotFound { kind: "folder", .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_same_name_folders_are_renamed_and_deleted_by_id() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_offline_vault(&tmp).await;
    // The owner's stray folders from the old auto-name "+": three share one name.
    let ids: Vec<FolderId> = (0..3u8)
        .map(|n| FolderId::new_v7(T0 + u64::from(n), [n + 1; 10]))
        .collect();
    for (n, id) in ids.iter().enumerate() {
        vault
            .upsert_folder(&Folder {
                id: *id,
                vault_id: vault.vault_id(),
                name: "Folder 35".to_owned(),
                created_at_ms: T0 + n as u64,
                updated_at_ms: T0 + n as u64,
            })
            .await
            .expect("legacy duplicate");
    }
    vault
        .create_folder("Folder 36", T0 + 10)
        .expect("Folder 36");

    // Renaming one of three same-name folders touches only that id; "Folder 35" is still taken
    // by the other two, so it can only move to a new name.
    assert!(matches!(
        vault.rename_folder(ids[0], " folder 35", T0 + 11),
        Err(StoreError::Validation(_))
    ));
    vault
        .rename_folder(ids[1], "Receipts", T0 + 12)
        .expect("rename one duplicate");
    vault
        .delete_folder(ids[2], T0 + 13)
        .await
        .expect("delete one duplicate");

    let folders = vault.list_folders().await.expect("list");
    assert_eq!(names(&folders), ["Folder 35", "Folder 36", "Receipts"]);
    assert_eq!(
        folders.iter().find(|f| f.name == "Receipts").map(|f| f.id),
        Some(ids[1])
    );
    assert_eq!(
        folders.iter().find(|f| f.name == "Folder 35").map(|f| f.id),
        Some(ids[0])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_removes_the_folder_row_and_keeps_its_items_unfiled() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_offline_vault(&tmp).await;
    let bank = vault.create_folder("Bank", T0).expect("Bank");
    let other = vault.create_folder("Other", T0).expect("Other");
    let a = put_login(&vault, 1, Some(bank.id)).await;
    let b = put_login(&vault, 2, Some(bank.id)).await;
    let trashed = put_login(&vault, 3, Some(bank.id)).await;
    vault.trash_item(trashed, T0 + 5).await.expect("trash");
    let elsewhere = put_login(&vault, 4, Some(other.id)).await;

    vault
        .delete_folder(bank.id, T0 + 10)
        .await
        .expect("delete Bank");

    // A real delete (replicated by Private Base as a delete marker), not a hidden row.
    assert_eq!(folder_rows(&vault, bank.id), 0);
    assert_eq!(names(&vault.list_folders().await.expect("list")), ["Other"]);
    // Every item survives; the ones that were in the folder (trashed too) are unfiled.
    for id in [a, b, trashed] {
        let item = vault.get_item(id).await.expect("item kept");
        assert_eq!(item.metadata.folder_id, None);
    }
    assert_eq!(
        vault
            .get_item(elsewhere)
            .await
            .expect("other")
            .metadata
            .folder_id,
        Some(other.id)
    );
    let all = vault
        .list_items(&ItemFilter {
            include_trashed: true,
            ..ItemFilter::default()
        })
        .await
        .expect("list items");
    assert_eq!(all.len(), 4);

    assert!(matches!(
        vault.delete_folder(bank.id, T0 + 11).await,
        Err(StoreError::NotFound { kind: "folder", .. })
    ));
}
