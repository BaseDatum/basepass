// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Device names through `arxiph_store::device_names` (backed by Private Base): rename, clear,
//! the 64-character limit, the id-keyed map the device lists join against, and the live watch
//! that fires on a rename.

use std::time::Duration;

use arxiph_store::{
    ArxiphVault, LiveSurface, MAX_DEVICE_NAME_CHARS, StoreError, VaultOpenOptions, VaultProfile,
};
use privatebase::{LockConfig, Options, QuickstartKeystore, WatchEvent};
use tempfile::TempDir;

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
    ArxiphVault::open(tmp.path().join("names.db"), opts)
        .await
        .expect("open offline vault")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_clear_and_limit() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_offline_vault(&tmp).await;

    // Sync never started, so Private Base gave no default name: the short id shows.
    let names = vault.device_names().expect("names");
    assert_eq!(
        names.own_device_hex.len(),
        64,
        "own id is full lowercase hex"
    );
    assert_eq!(names.own_name(), None);
    let own = names.own_device_hex.clone();
    assert_eq!(
        names.label_for(&own).primary(),
        format!("device {}", &own[..8])
    );

    let stored = vault
        .set_own_device_name("  Sky's\tMacBook  Pro ")
        .expect("rename");
    assert_eq!(
        stored.as_deref(),
        Some("Sky's MacBook Pro"),
        "cleaned by Private Base"
    );
    assert_eq!(
        vault.own_device_name().expect("own name").as_deref(),
        Some("Sky's MacBook Pro")
    );
    let names = vault.device_names().expect("names");
    assert_eq!(names.own_name(), Some("Sky's MacBook Pro"));
    let label = names.label_for(&own.to_ascii_uppercase());
    assert_eq!(label.primary(), "Sky's MacBook Pro");
    assert_eq!(label.secondary(), Some(&own[..8]));

    let at_limit = "n".repeat(MAX_DEVICE_NAME_CHARS);
    assert_eq!(
        vault
            .set_own_device_name(&at_limit)
            .expect("64 chars")
            .as_deref(),
        Some(at_limit.as_str())
    );
    let too_long = "n".repeat(MAX_DEVICE_NAME_CHARS + 1);
    assert!(matches!(
        vault.set_own_device_name(&too_long),
        Err(StoreError::Validation(_))
    ));
    assert_eq!(
        vault.own_device_name().expect("own").as_deref(),
        Some(at_limit.as_str())
    );

    assert_eq!(vault.set_own_device_name("   ").expect("clear"), None);
    assert_eq!(vault.own_device_name().expect("own"), None);
    assert_eq!(vault.device_names().expect("names").own_name(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_fires_the_device_names_watch() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_offline_vault(&tmp).await;
    // The table exists once Private Base wrote the first name.
    vault.set_own_device_name("First").expect("first name");
    let watch = vault
        .watch_surface(LiveSurface::DeviceNames)
        .expect("device names watch");
    let (tx, rx) = std::sync::mpsc::channel();
    let _guard = watch.on_event(move |event| {
        if matches!(event, WatchEvent::Rows(_)) {
            let _ = tx.send(());
        }
    });
    // Initial rows, then the rename.
    rx.recv_timeout(Duration::from_secs(10))
        .expect("initial rows");
    vault.set_own_device_name("Renamed").expect("rename");
    rx.recv_timeout(Duration::from_secs(10))
        .expect("watch fires on rename");
}
