// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! No Virtual Device is the normal free peer-to-peer setup: "Sync now" succeeds and real
//! device-to-device sync reports healthy status without one (never "needs attention").

use std::sync::Arc;
use std::time::Duration;

use arxiph_store::{ArxiphVault, SyncBadgeState, VaultOpenOptions, VaultProfile};
use privatebase::{LockConfig, Options, PrivateBase, QuickstartKeystore};
use tempfile::TempDir;

fn p2p_options(key_slot: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_now_without_virtual_device_is_healthy_peer_to_peer() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_options("no-vd-a")),
    )
    .await
    .expect("open vault A");

    assert!(vault_a.privatebase().virtual_device_endpoint().is_none());
    assert!(!vault_a.has_active_virtual_device());

    // Single device, no Virtual Device: Sync Now is not an error.
    let solo = vault_a.sync_now().await.expect("sync now without a VD");
    assert!(solo.virtual_device_endpoint.is_none());
    assert_ne!(solo.badge, SyncBadgeState::Attention, "{solo:?}");
    assert!(solo.blocking_conditions.is_empty(), "{solo:?}");

    // Link a second device: device-to-device sync is healthy without a Virtual Device.
    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = Arc::new(
        PrivateBase::join_with(
            dir_b.path().join("personal.db"),
            invite,
            p2p_options("no-vd-b"),
        )
        .await
        .expect("join device B"),
    );
    let vault_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap B");
    vault_b
        .privatebase()
        .configure_master_password("sync-no-vd-device-b-pass!")
        .expect("configure password on B");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let summary = loop {
        let summary = vault_a
            .sync_now()
            .await
            .expect("sync now with a linked peer");
        if summary.connected_peers >= 1 && summary.badge == SyncBadgeState::Synced {
            break summary;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer sync never became healthy without a VD: {summary:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(summary.virtual_device_endpoint.is_none());
    assert!(!summary.is_stuck);
    assert!(summary.blocking_conditions.is_empty(), "{summary:?}");
    assert_eq!(summary.label, "Synced");

    vault_b.close().await;
    vault_a.close().await;
}
