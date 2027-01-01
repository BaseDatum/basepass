// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Manual end-to-end harness: a throwaway vault (in-memory keystore, never the OS keychain)
//! signs in to the production Arxiph Private Base app and connects the hosted Virtual Device.
//!
//! Ignored by default (needs the network and a person). Two modes:
//!
//! - Email code (the app's real sign-in path):
//!   ```sh
//!   ARXIPH_E2E_EMAIL=you@example.com ARXIPH_E2E_CODE_FILE=/tmp/x/code \
//!     cargo test -p arxiph-store --test live_virtual_device -- --ignored --nocapture
//!   ```
//!   The code is sent to `ARXIPH_E2E_EMAIL`; write it into `ARXIPH_E2E_CODE_FILE` within 10
//!   minutes. The code is never printed.
//! - Bearer (a console-minted test-user session): `ARXIPH_E2E_VD_BEARER_FILE=/tmp/x/bearer`
//!   (file holds the access token; never printed).
//!
//! Prints only the Virtual Device state, code, and whether an endpoint was resolved.

use std::time::Duration;

use arxiph_crypto::secret::SecretString;
use arxiph_store::{
    ArxiphVault, DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, VaultOpenOptions,
    VaultProfile, VirtualDeviceAccessStatus,
};
use privatebase::{LockConfig, Options, QuickstartKeystore, VirtualDeviceConnectOptions};

fn read_secret_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn report(label: &str, status: &VirtualDeviceAccessStatus) {
    println!(
        "{label}: access={:?} code={:?} endpoint_resolved={}",
        status.access,
        status.code,
        status.endpoint.is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs production Private Base and a person; manual end-to-end harness"]
async fn sign_in_and_connect_hosted_virtual_device_in_production() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let options = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot("arxiph-live-vd")
        .lan_discovery(false)
        .ephemeral(true);
    let vault = ArxiphVault::open(
        dir.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(options),
    )
    .await
    .expect("open throwaway vault");
    vault
        .configure_hosted_sign_in(
            DEFAULT_PRIVATEBASE_APP_ID,
            DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
        )
        .expect("configure hosted sign-in");

    let signed_out = vault.connect_virtual_device().await.expect("connect");
    report("signed out", &signed_out);

    if let Some(bearer) = std::env::var("ARXIPH_E2E_VD_BEARER_FILE")
        .ok()
        .and_then(|p| read_secret_file(&p))
    {
        let status = vault
            .privatebase()
            .virtual_device()
            .connect_with(VirtualDeviceConnectOptions {
                bearer_token: Some(bearer),
                use_purchaser: None,
                endpoint: None,
            })
            .await
            .expect("connect with bearer");
        report("bearer", &VirtualDeviceAccessStatus::from(&status));
    }

    if let (Ok(email), Ok(code_file)) = (
        std::env::var("ARXIPH_E2E_EMAIL"),
        std::env::var("ARXIPH_E2E_CODE_FILE"),
    ) {
        let started = vault
            .start_email_sign_in(&email)
            .await
            .expect("send sign-in code");
        println!("code sent; waiting for {code_file}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        let code = loop {
            if let Some(code) = read_secret_file(&code_file) {
                break code;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no code within 10 minutes"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        };
        vault
            .verify_email_sign_in(&started.otp_id, &SecretString::from(code))
            .await
            .expect("verify sign-in code");
        println!("signed in: {}", vault.is_signed_in());
        let status = vault.connect_virtual_device().await.expect("connect");
        report("signed in", &status);
        let summary = vault.sync_now().await.expect("sync now");
        println!(
            "sync now: badge={:?} virtual_device={:?} vd_endpoint_set={}",
            summary.badge,
            summary.virtual_device.access,
            summary.virtual_device_endpoint.is_some()
        );
        vault.sign_out_hosted().await.expect("sign out");
        let after = vault.connect_virtual_device().await.expect("connect");
        report("after sign-out", &after);
        let summary = vault.sync_now().await.expect("sync now after sign-out");
        println!("after sign-out sync now: badge={:?}", summary.badge);
    }

    vault.close().await;
}
