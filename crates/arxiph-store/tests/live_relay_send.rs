// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Manual end-to-end harness: creates a real text Send from a throwaway vault over the hosted
//! Private Base relay (no Virtual Device) and keeps serving it so a browser can open the link.
//!
//! Ignored by default (needs the network). Run:
//! ```sh
//! ARXIPH_E2E_URL_FILE=/tmp/x/url ARXIPH_E2E_SERVE_SECS=600 \
//!   cargo test -p arxiph-store --test live_relay_send -- --ignored --nocapture
//! ```
//! The bearer URL (with its `#` key) is written only to `ARXIPH_E2E_URL_FILE` (mode 0600) and
//! is never printed.

use std::io::Write as _;
use std::time::Duration;

use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_store::sends::{CreateSendRequest, SendKind, SendService};
use arxiph_store::{ArxiphVault, DEFAULT_PRIVATEBASE_RELAY_URL, VaultOpenOptions, VaultProfile};
use privatebase::{Expiry, LinkAvailability, LinkPassword};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the hosted Private Base relay; manual end-to-end harness"]
async fn serve_real_text_send_over_hosted_relay() {
    let url_file = std::env::var("ARXIPH_E2E_URL_FILE").expect("set ARXIPH_E2E_URL_FILE");
    let serve_secs: u64 = std::env::var("ARXIPH_E2E_SERVE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);

    let dir = tempfile::TempDir::new().expect("tempdir");
    let pb_opts = privatebase::Options {
        keystore: privatebase::QuickstartKeystore::InMemoryTest,
        network_enabled: true,
        lan_discovery: false,
        relay_presence_discovery: false,
        ephemeral: true,
        relay_endpoint: Some(DEFAULT_PRIVATEBASE_RELAY_URL.to_owned()),
        ..privatebase::Options::default()
    };
    let vault = ArxiphVault::open(
        dir.path().join("personal.db"),
        VaultOpenOptions {
            profile: VaultProfile::Desktop,
            vault_name: "Personal".to_owned(),
            lock_config: privatebase::LockConfig::default(),
            privatebase_options: pb_opts,
            ..VaultOpenOptions::default()
        },
    )
    .await
    .expect("open throwaway vault");
    vault.start_sync().await.expect("start sync");

    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms");
    let created = SendService::new(&vault)
        .create(
            CreateSendRequest {
                name: "Wi-Fi password for the studio".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string(
                    "Network: Arxiph Studio\nPassword: tidal-amber-lantern-42\n\nThe guest network is on the 5 GHz band."
                        .to_owned(),
                )),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(7),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: false,
            },
            now_ms,
        )
        .await
        .expect("create Send");
    assert_eq!(
        created.availability,
        LinkAvailability::WhileYourDevicesAreOnline
    );
    println!("send created; displayed link: {}", created.display_url());

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode_0600()
        .open(&url_file)
        .expect("open url file");
    file.write_all(created.url.expose_secret().as_bytes())
        .expect("write url");
    drop(file);

    println!("serving for {serve_secs}s");
    tokio::time::sleep(Duration::from_secs(serve_secs)).await;
}

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}

impl Mode0600 for std::fs::OpenOptions {
    #[cfg(unix)]
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt as _;
        self.mode(0o600)
    }

    #[cfg(not(unix))]
    fn mode_0600(&mut self) -> &mut Self {
        self
    }
}
