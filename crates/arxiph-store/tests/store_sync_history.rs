// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Two-device CRDT sync, concurrent edit convergence, Counter/Max merge rules, and
//! losing password history preservation in `privatebase_col_history` (BP-15 Done-When #3).

use std::sync::Arc;
use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::items::record_item_use;
use arxiph_store::{ArxiphVault, ItemType, VaultOpenOptions, VaultProfile, VaultStore};
use privatebase::{LockConfig, Options, PrivateBase, QueryRowExt, QuickstartKeystore};
use tempfile::TempDir;

fn p2p_pb_options(key_slot: &str, listen_addr: std::net::SocketAddr) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr(listen_addr)
        .lan_discovery(false)
        .ephemeral(true)
}

fn loopback_any_addr() -> std::net::SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

async fn wait_until(label: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(pred(), "timed out waiting for {label}");
}

fn item_and_secrets_synced(vault: &ArxiphVault, item_id: ItemId) -> bool {
    let pb = vault.privatebase();
    let id_str = item_id.to_string();
    let Some(_vault_id_str) = pb
        .query("SELECT vault_id FROM vault_meta LIMIT 1", ())
        .ok()
        .and_then(|r| {
            r.rows
                .first()
                .and_then(|row| row.as_str(0))
                .map(str::to_owned)
        })
    else {
        return false;
    };
    let has_meta_key = pb
        .get_secret(
            "vault_meta",
            (arxiph_store::VAULT_META_SINGLETON_KEY,),
            "vault_item_key",
        )
        .ok()
        .flatten()
        .is_some_and(|h| {
            let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
            h.close();
            ok
        });
    let has_item = pb
        .query("SELECT id FROM vault_items WHERE id = ?1", (&id_str,))
        .is_ok_and(|r| !r.rows.is_empty());
    if !(has_meta_key && has_item) {
        return false;
    }
    let has_key = pb
        .get_secret("vault_items", (&id_str,), "wrapped_item_key")
        .ok()
        .flatten()
        .is_some_and(|h| {
            let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
            h.close();
            ok
        });
    let has_payload = pb
        .get_secret("vault_items", (&id_str,), "payload_secret")
        .ok()
        .flatten()
        .is_some_and(|h| {
            let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
            h.close();
            ok
        });
    let has_password = pb
        .get_secret("vault_items", (&id_str,), "password_secret")
        .ok()
        .flatten()
        .is_some_and(|h| {
            let ok = h.reveal_text().is_ok_and(|s| !s.is_empty());
            h.close();
            ok
        });
    has_key && has_payload && has_password
}

fn read_secret_bytes(vault: &ArxiphVault, id_str: &str, col: &str) -> Option<Vec<u8>> {
    let handle = vault
        .privatebase()
        .get_secret("vault_items", (id_str,), col)
        .ok()
        .flatten()?;
    let bytes = handle.reveal_bytes().ok().map(|b| b.as_slice().to_vec());
    handle.close();
    bytes.filter(|b| !b.is_empty())
}

fn read_secret_text(vault: &ArxiphVault, id_str: &str, col: &str) -> Option<String> {
    let handle = vault
        .privatebase()
        .get_secret("vault_items", (id_str,), col)
        .ok()
        .flatten()?;
    let text = handle.reveal_text().ok().map(|s| s.as_str().to_owned());
    handle.close();
    text.filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_device_concurrent_edits_merge_and_preserve_losing_password_history() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    // Bind loopback ephemeral ports directly (Device A stays running while Device B reconnects,
    // avoiding any bind-drop-rebind port race across concurrent tests).
    let addr_a = loopback_any_addr();
    let addr_b = loopback_any_addr();

    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("bp15-sync-a", addr_a)),
    )
    .await
    .expect("open vault A");

    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = Arc::new(
        PrivateBase::join_with(
            dir_b.path().join("personal.db"),
            invite,
            p2p_pb_options("bp15-sync-b", addr_b),
        )
        .await
        .expect("join device B"),
    );
    let vault_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap vault B");
    // A joined vault refuses all data access until it has a master password.
    vault_b
        .privatebase()
        .configure_master_password("store-sync-history-b-pass!")
        .expect("configure password on B");

    // Both devices derive the identical VaultId before the first sync batch completes.
    assert_eq!(vault_a.vault_id(), vault_b.vault_id());

    // 1. Device A creates a login item with initial password and syncs to Device B.
    let t0 = 1_767_052_800_000_u64;
    let item_id = ItemId::new_v7(t0, [0x44; 10]);
    let initial_pw = "initial-password-v1";
    let initial_item = VaultItem::new(
        ItemMetadata::new(item_id, vault_a.vault_id(), ItemType::Login, "GitHub", t0),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(SecretString::from(initial_pw)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid initial login");
    vault_a
        .put_item(&initial_item, t0)
        .await
        .expect("put initial item on A");

    // Wait for vault_meta, vault_items row, and both secret columns to arrive on Device B.
    wait_until(
        "initial item, secret columns & vault_meta synced to B",
        Duration::from_secs(20),
        || item_and_secrets_synced(&vault_b, item_id),
    )
    .await;

    let item_on_b = vault_b
        .get_item(item_id)
        .await
        .expect("B decrypts synced item");
    match &item_on_b.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(initial_pw)
            );
        }
        other => panic!("expected Login on B, got {other:?}"),
    }

    // 2. Partition the two devices by taking Device B offline (keeping Device A's
    //    ephemeral Iroh PeerId stable so Device B can reconnect to its invite bootstrap peer).
    vault_b.privatebase().stop_sync().await;

    let pw_a = "device-a-concurrent-password";
    let pw_b = "device-b-concurrent-password";

    let mut edit_a = vault_a.get_item(item_id).await.expect("load on A");
    if let ItemContent::Login(ref mut l) = edit_a.payload.content {
        l.password = Some(SecretString::from(pw_a));
    }
    vault_a
        .put_item(&edit_a, t0 + 1_000)
        .await
        .expect("offline edit on A");
    record_item_use(&vault_a, item_id, t0 + 2_000).expect("record use on A");

    let mut edit_b = vault_b.get_item(item_id).await.expect("load on B");
    if let ItemContent::Login(ref mut l) = edit_b.payload.content {
        l.password = Some(SecretString::from(pw_b));
    }
    vault_b
        .put_item(&edit_b, t0 + 1_500)
        .await
        .expect("offline edit on B");
    record_item_use(&vault_b, item_id, t0 + 3_000).expect("record use on B");

    // 3. Reconnect Device B and wait for CRDT convergence (use_count == 2 on both devices).
    vault_b
        .privatebase()
        .start_sync()
        .await
        .expect("restart sync B");

    let id_str = item_id.to_string();
    let expected_last = Some(i64::try_from(t0 + 3_000).unwrap_or(0));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let (mut last_a, mut last_b) = (None, None);
    let mut secrets_converged = false;
    while tokio::time::Instant::now() < deadline {
        last_a = vault_a
            .privatebase()
            .query(
                "SELECT use_count, last_used_at_ms, rev FROM vault_items WHERE id = ?1",
                (&id_str,),
            )
            .ok()
            .and_then(|r| {
                r.rows
                    .first()
                    .map(|row| (row.as_i64(0), row.as_i64(1), row.as_i64(2)))
            });
        last_b = vault_b
            .privatebase()
            .query(
                "SELECT use_count, last_used_at_ms, rev FROM vault_items WHERE id = ?1",
                (&id_str,),
            )
            .ok()
            .and_then(|r| {
                r.rows
                    .first()
                    .map(|row| (row.as_i64(0), row.as_i64(1), row.as_i64(2)))
            });
        if last_a.map(|(c, l, _)| (c, l)) == Some((Some(2), expected_last))
            && last_b.map(|(c, l, _)| (c, l)) == Some((Some(2), expected_last))
        {
            let payload_a = read_secret_bytes(&vault_a, &id_str, "payload_secret");
            let payload_b = read_secret_bytes(&vault_b, &id_str, "payload_secret");
            let pw_col_a = read_secret_text(&vault_a, &id_str, "password_secret");
            let pw_col_b = read_secret_text(&vault_b, &id_str, "password_secret");
            if payload_a.is_some()
                && payload_a == payload_b
                && pw_col_a.is_some()
                && pw_col_a == pw_col_b
            {
                secrets_converged = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        last_a.map(|(c, l, _)| (c, l)) == Some((Some(2), expected_last))
            && last_b.map(|(c, l, _)| (c, l)) == Some((Some(2), expected_last))
            && secrets_converged,
        "timed out waiting for CRDT counter & secret convergence: A={last_a:?}, B={last_b:?}, secrets_converged={secrets_converged}, expected=(Some(2), {expected_last:?}), status_a={:?}, status_b={:?}",
        vault_a.privatebase().status(),
        vault_b.privatebase().status(),
    );

    // 4. Verify both devices converged on the same winning password AND preserved the
    //    losing concurrent password in `privatebase_col_history`.
    let final_a = vault_a.get_item(item_id).await.expect("final A");
    let final_b = vault_b.get_item(item_id).await.expect("final B");
    let winner_a = match &final_a.payload.content {
        ItemContent::Login(l) => l
            .password
            .as_ref()
            .expect("winner password A")
            .expose_secret()
            .to_owned(),
        other => panic!("expected Login on A, got {other:?}"),
    };
    let winner_b = match &final_b.payload.content {
        ItemContent::Login(l) => l
            .password
            .as_ref()
            .expect("winner password B")
            .expose_secret()
            .to_owned(),
        other => panic!("expected Login on B, got {other:?}"),
    };
    assert_eq!(
        winner_a, winner_b,
        "both devices must converge to the same winner"
    );
    assert!(
        winner_a == pw_a || winner_a == pw_b,
        "winner must be one of the two concurrent passwords, got {winner_a}"
    );
    let col_winner =
        read_secret_text(&vault_a, &id_str, "password_secret").expect("converged password_secret");
    assert!(col_winner == pw_a || col_winner == pw_b);
    let loser = if col_winner == pw_a { pw_b } else { pw_a };

    // Wait briefly if history table replication lags behind the row batch by one tick.
    wait_until(
        "losing password preserved in privatebase_col_history",
        Duration::from_secs(10),
        || {
            vault_a
                .privatebase()
                .list_column_history("vault_items", (&id_str,), "password_secret", None)
                .ok()
                .is_some_and(|entries| {
                    entries.iter().any(|e| match &e.value {
                        privatebase::ColumnHistoryValue::Secret(h) => {
                            h.reveal_text().ok().is_some_and(|s| s.as_str() == loser)
                        }
                        _ => false,
                    })
                })
        },
    )
    .await;

    let history_a = vault_a
        .list_password_history(item_id, None)
        .await
        .expect("list password history on A");
    let loser_entry = history_a
        .iter()
        .find(|snap| snap.password.expose_secret() == loser)
        .expect("losing concurrent password must be present in password history");
    assert!(!loser_entry.author_device_id.is_empty());

    // Verify PasswordHistorySnapshot Debug redacts password.
    let dbg = format!("{loser_entry:?}");
    assert!(
        !dbg.contains(loser),
        "Debug must redact historical password"
    );

    // 5. Restore the losing password via restore_password_history and verify get_item returns it.
    vault_a
        .restore_password_history(item_id, &loser_entry.entry_id, t0 + 10_000)
        .await
        .expect("restore losing password");

    let restored_item = vault_a.get_item(item_id).await.expect("get restored item");
    match restored_item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(loser)
            );
        }
        other => panic!("expected Login after restore, got {other:?}"),
    }

    vault_b.close().await;
    vault_a.close().await;
}
