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

/// Signed out of Private Base (hosted auth configured for the production Arxiph app, no
/// session): the hosted Virtual Device reports `SignInRequired` as a status, the sync summary
/// carries it, and "Sync now" still succeeds without any needs-attention condition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_hosted_virtual_device_is_a_status_not_an_error() {
    use arxiph_store::contacts::{ContactsAuth, ContactsSetup, configure_contacts};
    use arxiph_store::{
        DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, VirtualDeviceAccess,
    };

    let dir = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        dir.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            // Ephemeral storage reports E5028 before any sign-in check unless it opts in to
            // the virtual-device credit; Arxiph's real vaults are never ephemeral.
            .with_privatebase_options(
                p2p_options("hosted-vd-signed-out").ephemeral_virtual_device_credit(true),
            ),
    )
    .await
    .expect("open vault");
    configure_contacts(
        &vault,
        ContactsSetup {
            app_id_hex: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
            publishable_key: DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY.to_owned(),
            handles_base_url: Some("http://127.0.0.1:1".to_owned()),
            auth: ContactsAuth::Hosted { passkey: None },
        },
    )
    .expect("configure hosted auth");

    let status = vault
        .connect_virtual_device()
        .await
        .expect("signed-out connect is a status");
    assert_eq!(status.access, VirtualDeviceAccess::SignInRequired);
    assert_eq!(status.code, Some(5011));
    assert!(!status.is_attached());

    let summary = vault.sync_now().await.expect("sync now without a VD");
    assert_eq!(
        summary.virtual_device.access,
        VirtualDeviceAccess::SignInRequired
    );
    assert!(summary.virtual_device_endpoint.is_none());
    assert_ne!(summary.badge, SyncBadgeState::Attention, "{summary:?}");
    assert!(summary.blocking_conditions.is_empty(), "{summary:?}");
    vault.close().await;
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
