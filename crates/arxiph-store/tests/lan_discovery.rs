// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! LAN discovery and LAN pairing on this machine, with no relay:
//! - two vaults with LAN discovery on find each other on the local network (Private Base
//!   `lan_discovery_status`) and sync an item;
//! - a device joining from a LAN pairing code receives the 6-digit confirmation code, opens the
//!   vault with the joined credentials once the showing device confirms, syncs, and reopens.

#![cfg(feature = "sync")]

use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::{
    ArxiphVault, ItemType, LanHealthState, LanReason, VaultOpenOptions, VaultProfile, VaultStore,
};
use privatebase::{LanPairingPurpose, LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

/// Peer-to-peer only: no relay, no relay presence, optional LAN discovery.
fn no_relay_options(key_slot: &str, lan: bool, listen: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr(listen.parse().expect("listen addr"))
        .lan_discovery(lan)
        .relay_presence_discovery(false)
}

fn vault_options(pb: Options) -> VaultOpenOptions {
    VaultOpenOptions::new("Personal")
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb)
}

async fn wait_until(label: &str, timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let ok = pred();
    if !ok {
        eprintln!("timed out waiting for {label}");
    }
    ok
}

fn login(vault: &ArxiphVault, seed: u8, title: &str) -> VaultItem {
    let t0 = 1_767_052_800_000_u64;
    VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(t0, [seed; 10]),
            vault.vault_id(),
            ItemType::Login,
            title,
            t0,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(SecretString::from("lan-synced-password")),
            ..LoginItem::default()
        }))),
    )
    .expect("valid login")
}

async fn item_arrives(vault: &ArxiphVault, id: ItemId, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(item) = vault.get_item(id).await
            && let ItemContent::Login(l) = &item.payload.content
            && l.password.as_ref().map(ExposeSecret::expose_secret) == Some("lan-synced-password")
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A multicast-blocking sandbox or firewall shows up as a degraded status with one of these.
fn blocked(reason: Option<LanReason>) -> bool {
    matches!(
        reason,
        Some(
            LanReason::SocketUnavailable
                | LanReason::LocalNetworkDenied
                | LanReason::SystemServiceUnavailable
                | LanReason::Unsupported
        )
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_vaults_with_lan_discovery_find_each_other_and_sync_without_a_relay() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        vault_options(no_relay_options("lan-disc-a", true, "0.0.0.0:0")),
    )
    .await
    .expect("open A");
    let invite = vault_a.create_device_invite().expect("invite from A");
    let vault_b = ArxiphVault::join_with_invite(
        dir_b.path().join("personal.db"),
        invite.expose_secret(),
        vault_options(no_relay_options("lan-disc-b", true, "0.0.0.0:0")),
    )
    .await
    .expect("B joins");
    vault_b
        .privatebase()
        .configure_master_password("lan-discovery-b-pass!2027")
        .expect("password on B");

    let found = wait_until(
        "both devices see each other on the LAN",
        Duration::from_secs(45),
        || {
            let (a, b) = (
                vault_a.lan_discovery_status(),
                vault_b.lan_discovery_status(),
            );
            a.health == LanHealthState::Active
                && b.health == LanHealthState::Active
                && a.peers_seen >= 1
                && b.peers_seen >= 1
        },
    )
    .await;
    let (a, b) = (
        vault_a.lan_discovery_status(),
        vault_b.lan_discovery_status(),
    );
    if !found && (blocked(a.reason) || blocked(b.reason)) {
        eprintln!(
            "SKIPPED: multicast is blocked on this host (A: {:?}/{:?}, B: {:?}/{:?}); \
             LAN discovery cannot be exercised here",
            a.health, a.reason, b.health, b.reason
        );
        vault_b.close().await;
        vault_a.close().await;
        return;
    }
    assert!(found, "LAN discovery: A {a:?}, B {b:?}");
    assert_eq!(vault_a.sync_summary().unwrap().lan_discovery, a);

    let item = login(&vault_a, 0x51, "Router");
    vault_a
        .put_item(&item, 1_767_052_800_000)
        .await
        .expect("put on A");
    assert!(
        item_arrives(&vault_b, item.metadata.id, Duration::from_secs(30)).await,
        "item synced A -> B with no relay"
    );
    vault_b.close().await;
    vault_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_pairing_join_shows_the_code_and_opens_with_joined_credentials() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        vault_options(no_relay_options("lan-join-a", false, "127.0.0.1:0")),
    )
    .await
    .expect("open A");
    let item = login(&vault_a, 0x52, "NAS");
    vault_a
        .put_item(&item, 1_767_052_800_000)
        .await
        .expect("put on A");
    let offer = vault_a
        .create_lan_pairing_offer(LanPairingPurpose::EnrolDevice)
        .expect("LAN pairing offer on A");

    // B scans the code: the request reaches A and both show the same 6-digit code.
    let pending = ArxiphVault::begin_lan_join(&offer.payload, Some(20_000))
        .await
        .expect("B begins the LAN join");
    let code = pending.confirmation_code().to_owned();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    let waiting = tokio::spawn(pending.complete());
    let mut shown = None;
    wait_until(
        "A shows the pending request",
        Duration::from_secs(10),
        || {
            shown = vault_a
                .pending_lan_pairings()
                .ok()
                .and_then(|p| p.into_iter().next());
            shown.is_some()
        },
    )
    .await;
    let shown = shown.expect("pending request on A");
    assert_eq!(
        shown.confirmation_code, code,
        "both devices show the same code"
    );
    vault_a
        .confirm_lan_pairing(shown.nonce, true)
        .expect("A confirms");
    let result = waiting
        .await
        .expect("join task")
        .expect("enrolment granted");
    assert!(result.joined_credentials.is_some());

    // B opens with the joined credentials and syncs.
    let path_b = dir_b.path().join("personal.db");
    let opts_b = || vault_options(no_relay_options("lan-join-b", false, "127.0.0.1:0"));
    let vault_b = ArxiphVault::open_lan_joined(&path_b, &result, opts_b())
        .await
        .expect("B opens with joined credentials");
    assert_eq!(vault_b.vault_id(), vault_a.vault_id());
    vault_b
        .privatebase()
        .configure_master_password("lan-join-b-pass!2027")
        .expect("password on B");
    assert!(
        item_arrives(&vault_b, item.metadata.id, Duration::from_secs(30)).await,
        "A's item reached the LAN-joined device"
    );
    let peers = vault_b.known_peers().expect("known peers on B");
    assert!(peers.iter().any(|p| p.peer_id == result.remote_peer_id));
    assert!(vault_b.close_with_grace(Duration::from_secs(5)).await);

    // A plain reopen reloads the saved credentials: same account, data still there.
    let reopened = ArxiphVault::open(&path_b, opts_b())
        .await
        .expect("plain reopen");
    assert_eq!(reopened.vault_id(), vault_a.vault_id());
    reopened.close().await;
    vault_a.close().await;
}
