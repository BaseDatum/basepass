// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared loopback test harness for `arxiph-store` handles and contacts tests (§14.1).
//!
//! Uses `privatebase::QuickstartKeystore::InMemoryTest` and an in-process `TestDirectory` so
//! tests never touch the host OS keychain or any external network endpoint.

#![allow(dead_code)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::SecretString;
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::share::apply_item_share_defaults;
use arxiph_store::contacts::{
    ContactStatus, ContactsAuth, ContactsService, ContactsSetup, HandleService, LookupStatus,
    configure_contacts,
};
use arxiph_store::requests::{CreateDataRequest, RequestFieldKindDto, RequestFieldSpec};
use arxiph_store::sends::{CreateSendRequest, SendKind};
use arxiph_store::{
    ArxiphVault, DEFAULT_PRIVATEBASE_APP_ID_BYTES, VaultOpenOptions, VaultProfile,
};
use handle_directory::testing::TestDirectory;
use privatebase::{Expiry, LinkConfig, LinkPassword, Options, QuickstartKeystore};

/// Deterministic test timestamp (2026-12-30T00:00:00Z in milliseconds).
pub const TEST_NOW_MS: u64 = 1_767_052_800_000;

/// Maximum wait window for in-process loopback contact/inbox deliveries (§14.1).
pub const WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Static bring-your-own-identity bearer token provider for `TestDirectory` tests.
pub struct StaticBearer(pub String);

impl fmt::Debug for StaticBearer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("StaticBearer").field(&"[REDACTED]").finish()
    }
}

impl privatebase::ExternalTokenProvider for StaticBearer {
    fn token(&self) -> Result<Option<String>, String> {
        Ok(Some(self.0.clone()))
    }
}

/// Signed-out external identity provider returning `Ok(None)` so `E6211` can be tested offline
/// against an in-process `TestDirectory` without contacting any remote host.
pub struct SignedOutBearer;

impl privatebase::ExternalTokenProvider for SignedOutBearer {
    fn token(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// Start an in-process reference `TestDirectory` bound to Arxiph's canonical app id.
pub async fn start_directory() -> TestDirectory {
    TestDirectory::start(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
        .await
        .expect("start reference handle directory")
}

/// Build hermetic in-memory Private Base options on an ephemeral loopback port.
pub fn test_pb_options() -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .listen_addr("127.0.0.1:0".parse().expect("loopback listen addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

/// Open an unprotected test [`ArxiphVault`] backed by an in-memory keystore and ephemeral
/// localhost LAN link serving (`127.0.0.1:0`) so Sends and Requests resolve deterministically
/// without port collisions or external networks.
pub async fn open_vault(dir: &Path, name: &str) -> ArxiphVault {
    let opts = VaultOpenOptions::new(name)
        .allow_unprotected_for_tests()
        .with_profile(VaultProfile::Desktop)
        .with_privatebase_options(test_pb_options());
    let vault = ArxiphVault::open(dir.join(format!("{name}.db")), opts)
        .await
        .expect("open test ArxiphVault");
    let link_cfg = LinkConfig {
        lan: true,
        lan_host: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        lan_port: 0,
        ..LinkConfig::default()
    };
    vault
        .privatebase()
        .set_link_config(link_cfg)
        .expect("configure loopback LinkConfig");
    vault
}

/// Build a [`ContactsSetup`] authenticating `subject` against `dirsrv` via bring-your-own
/// identity (`ContactsAuth::External`).
pub fn setup_for(dirsrv: &TestDirectory, subject: &str) -> ContactsSetup {
    let base_url = dirsrv.base_url().to_owned();
    ContactsSetup {
        app_id_hex: hex::encode(dirsrv.app_id()),
        publishable_key: dirsrv.publishable_key().to_owned(),
        handles_base_url: Some(base_url.clone()),
        auth: ContactsAuth::External {
            auth_base_url: base_url,
            provider: Arc::new(StaticBearer(dirsrv.issue_test_bearer(subject))),
        },
    }
}

/// Poll `f` every 50 ms until it returns `true` or `timeout` elapses.
pub async fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut f: F) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}

/// Connected two-vault fixture with both sides in [`ContactStatus::Connected`].
pub struct ConnectedPair {
    pub alice: ArxiphVault,
    pub bob: ArxiphVault,
    pub alice_bob_id: String,
    pub bob_alice_id: String,
}

/// Open two vaults against `dirsrv`, claim `alice_handle` and `bob_handle`, publish an epoch,
/// complete a connect/accept handshake, and wait until both vaults show `Connected`.
pub async fn connect_pair(
    tmp: &Path,
    dirsrv: &TestDirectory,
    alice_handle: &str,
    bob_handle: &str,
) -> ConnectedPair {
    let alice = open_vault(tmp, "alice").await;
    let bob = open_vault(tmp, "bob").await;

    configure_contacts(&alice, setup_for(dirsrv, "user-alice")).expect("configure alice");
    configure_contacts(&bob, setup_for(dirsrv, "user-bob")).expect("configure bob");

    HandleService::new(&alice)
        .claim(alice_handle, TEST_NOW_MS)
        .await
        .expect("alice claims handle");
    HandleService::new(&bob)
        .claim(bob_handle, TEST_NOW_MS)
        .await
        .expect("bob claims handle");
    dirsrv
        .publish_epoch()
        .await
        .expect("publish directory epoch");

    let alice_contacts = ContactsService::new(&alice);
    let bob_contacts = ContactsService::new(&bob);
    let mut cache = LookupCache::default();

    let lookup = alice_contacts
        .lookup_handle(bob_handle, &mut cache)
        .await
        .expect("alice resolves bob");
    assert_eq!(lookup.status, LookupStatus::New);
    let outgoing = alice_contacts
        .connect_lookup(lookup.lookup_id, Some("hi"), &mut cache, TEST_NOW_MS)
        .await
        .expect("alice sends connect request");
    let alice_bob_id = outgoing.contact_id;

    assert!(
        wait_until(WAIT_TIMEOUT, || {
            bob_contacts.requests().is_ok_and(|reqs| reqs.len() == 1)
        })
        .await,
        "bob should receive alice's connect request within timeout"
    );
    let bob_alice_id = bob_contacts
        .requests()
        .expect("bob requests")
        .pop()
        .expect("one incoming request")
        .contact
        .contact_id;

    let accepted = bob_contacts
        .accept_request(&bob_alice_id, TEST_NOW_MS + 1_000)
        .await
        .expect("bob accepts request");
    assert_eq!(accepted.status, ContactStatus::Connected);

    assert!(
        wait_until(WAIT_TIMEOUT, || {
            alice_contacts
                .get(&alice_bob_id)
                .is_ok_and(|c| c.status == ContactStatus::Connected)
        })
        .await,
        "alice should observe bob's acceptance within timeout"
    );

    ConnectedPair {
        alice,
        bob,
        alice_bob_id,
        bob_alice_id,
    }
}

/// Build a peer-to-peer credential [`CreateSendRequest`] using standard item-share defaults.
pub fn sample_login_send_request(
    name: &str,
    username: &str,
    password: &str,
    source_item_id: Option<ItemId>,
) -> CreateSendRequest {
    let mut req = CreateSendRequest {
        name: name.to_owned(),
        kind: SendKind::Credential,
        source_item_id,
        text: None,
        username: Some(username.to_owned()),
        password: Some(SecretString::from(password.to_owned())),
        notes: Some(SecretString::from("Shared login notes".to_owned())),
        file_name: None,
        file_mime: None,
        file_bytes: None,
        hide_sender: false,
        expires: Expiry::days(7),
        password_mode: LinkPassword::None,
        max_opens: Some(5),
        link_base: None,
        available_offline: false,
    };
    apply_item_share_defaults(&mut req, false);
    req
}

/// Build a simple single-field sensitive-data [`CreateDataRequest`].
pub fn sample_data_request(title: &str) -> CreateDataRequest {
    CreateDataRequest {
        title: title.to_owned(),
        message: Some("Please provide the credential.".to_owned()),
        requester_label: Some("Alice".to_owned()),
        fields: vec![RequestFieldSpec {
            name: "token".to_owned(),
            label: "API Token".to_owned(),
            kind: RequestFieldKindDto::Secret,
            required: true,
        }],
        target_folder_id: None,
        expires: Expiry::days(7),
        password_mode: LinkPassword::None,
        max_submissions: 1,
        auto_revoke_on_fulfilled: true,
        link_base: None,
    }
}
