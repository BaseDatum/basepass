// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A sent email sign-in code kept in the vault (`ArxiphVault::save_pending_email_sign_in`):
//! it survives closing and reopening the vault (the app ending), reads only while unlocked,
//! and is dropped when it expires or is cleared. In-memory keystore and temp dirs only; no
//! network, no hosted auth.

use arxiph_crypto::secret::{ExposeSecret as _, SecretString, secret_string};
use arxiph_store::hosted_sign_in::{PendingEmailSignIn, PendingEmailState};
use arxiph_store::{ArxiphVault, StoreError, VaultOpenOptions, VaultProfile, VaultStore as _};
use privatebase::{KdfProfile, Options, QuickstartKeystore};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "Pending-Email-Sign-In!2027";
const NOW: u64 = 1_800_000_000;

fn options(slot: &str) -> VaultOpenOptions {
    VaultOpenOptions::new("Personal")
        .with_profile(VaultProfile::Desktop)
        .with_privatebase_options(
            Options::new()
                .keystore(QuickstartKeystore::InMemoryTest)
                .key_slot(slot)
                .network_enabled(false)
                .lan_discovery(false),
        )
}

async fn create_vault(tmp: &TempDir, slot: &str) -> ArxiphVault {
    let vault = ArxiphVault::open(tmp.path().join("personal.db"), options(slot))
        .await
        .expect("create vault");
    vault
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("master password");
    vault
}

async fn reopen_unlocked(tmp: &TempDir, slot: &str) -> ArxiphVault {
    let vault = ArxiphVault::open(tmp.path().join("personal.db"), options(slot))
        .await
        .expect("reopen vault");
    assert!(vault.is_locked(), "a cold start opens locked");
    assert!(
        matches!(vault.pending_email_sign_in(NOW), Err(StoreError::Locked)),
        "the pending sign-in is readable only once unlocked"
    );
    vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock");
    vault
}

fn pending(expires_in: u64) -> PendingEmailSignIn {
    PendingEmailSignIn {
        email: "owner@example.com".to_owned(),
        otp_id: secret_string("0123456789abcdef0123456789abcdef".to_owned()),
        expires_at_unix_secs: NOW + expires_in,
        resend_after_unix_secs: NOW + 30,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_sign_in_survives_restart_then_clears() {
    let tmp = TempDir::new().expect("tempdir");
    let slot = "pending-email-restart";
    let vault = create_vault(&tmp, slot).await;
    assert!(matches!(
        vault.pending_email_sign_in(NOW).expect("read"),
        PendingEmailState::None
    ));
    vault
        .save_pending_email_sign_in(&pending(600))
        .expect("save");
    assert!(vault.close().await, "database closes (the app ends)");

    let vault = reopen_unlocked(&tmp, slot).await;
    let PendingEmailState::Live(restored) = vault.pending_email_sign_in(NOW + 60).expect("read")
    else {
        panic!("the sent code is still waiting after a restart");
    };
    assert_eq!(restored.email, "owner@example.com");
    assert_eq!(
        restored.otp_id.expose_secret(),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(restored.expires_at_unix_secs, NOW + 600);
    assert_eq!(restored.resend_after_unix_secs, NOW + 30);

    // A new code replaces the old one (one pending sign-in per device).
    let mut newer = pending(900);
    newer.otp_id = secret_string("fedcba9876543210fedcba9876543210".to_owned());
    vault.save_pending_email_sign_in(&newer).expect("replace");
    let PendingEmailState::Live(restored) = vault.pending_email_sign_in(NOW).expect("read") else {
        panic!("replaced code waiting");
    };
    assert_eq!(
        restored.otp_id.expose_secret(),
        "fedcba9876543210fedcba9876543210"
    );

    // Verified or cancelled: gone, also after the next restart.
    vault.clear_pending_email_sign_in().expect("clear");
    assert!(matches!(
        vault.pending_email_sign_in(NOW).expect("read"),
        PendingEmailState::None
    ));
    assert!(vault.close().await);
    let vault = reopen_unlocked(&tmp, slot).await;
    assert!(matches!(
        vault.pending_email_sign_in(NOW).expect("read"),
        PendingEmailState::None
    ));
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_pending_sign_in_is_reported_once_and_dropped() {
    let tmp = TempDir::new().expect("tempdir");
    let slot = "pending-email-expiry";
    let vault = create_vault(&tmp, slot).await;
    vault
        .save_pending_email_sign_in(&pending(600))
        .expect("save");
    assert!(vault.close().await);

    let vault = reopen_unlocked(&tmp, slot).await;
    // Reading at the expiry second: expired, reported with its email, and deleted.
    let PendingEmailState::Expired(expired) = vault.pending_email_sign_in(NOW + 600).expect("read")
    else {
        panic!("a code past its expiry is reported expired");
    };
    assert_eq!(expired.email, "owner@example.com");
    assert!(matches!(
        vault.pending_email_sign_in(NOW + 600).expect("read"),
        PendingEmailState::None
    ));
    assert!(vault.close().await);
    let vault = reopen_unlocked(&tmp, slot).await;
    assert!(matches!(
        vault.pending_email_sign_in(NOW).expect("read"),
        PendingEmailState::None
    ));
    vault.close().await;
}
