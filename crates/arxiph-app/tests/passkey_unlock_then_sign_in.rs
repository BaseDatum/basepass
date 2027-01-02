// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owner report 2027-01-02: after a security-key (passkey PRF) unlock, "Sign in with email" on
//! the "Add an always-on copy" card showed `SIGN_IN_FAILED`. A passkey unlock must leave hosted
//! auth exactly as usable as a password unlock: the email code request reaches the sign-in
//! service, and a failure there is reported as what it is, never a connection problem.
//!
//! Hermetic: `QuickstartKeystore::InMemoryTest`, a scripted PRF authenticator (no HID), and a
//! loopback stub for the hosted-auth service (no network, no real keychain).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arxiph_app::contacts_state::{ContactsCommand, ContactsEvent};
use arxiph_app::contacts_worker::{
    ContactsWorkerState, handle_contacts_command, on_vault_unlocked,
};
use arxiph_app::desktop::ctap_prompt::{
    DiagnosticPasskeyAuthenticator, create_prf_credential_for_enrollment,
};
use arxiph_app::desktop::hid_executor::ctap_hid_executor;
use arxiph_app::worker::{WorkerEvent, WorkerInbox};
use arxiph_core::project::{DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY};
use arxiph_crypto::secret::secret_string;
use arxiph_platform::unlock::UnlockController;
use arxiph_store::contacts::{ContactsAuth, ContactsSetup, HandleService};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::sync_engine::hosted_auth::{
    PasskeyAuthenticator, PasskeyCapabilities, PasskeyError, PrfSupport,
};
use privatebase::{AuthConfig, LockConfig, Options, PasskeyPrfKeyGate, QuickstartKeystore};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MASTER_PASSWORD: &str = "Passkey-Then-Email-Sign-In!2027";
const RP_ID: &str = "arxiph.com";
const CONNECTION_MESSAGE: &str = "Couldn't sign in. Check your connection and try again.";

/// Reproducible PRF security key: `get` returns `keyed_hash(credential key, eval.first)`.
#[derive(Default)]
struct FakeSecurityKey {
    next_seq: AtomicU64,
    credentials: Mutex<HashMap<Vec<u8>, [u8; 32]>>,
}

impl PasskeyAuthenticator for FakeSecurityKey {
    fn capabilities(&self) -> PasskeyCapabilities {
        PasskeyCapabilities {
            available: true,
            prf: PrfSupport::Supported,
        }
    }

    fn create(&self, _request_json: &str) -> Result<String, PasskeyError> {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let cred_id = blake3::derive_key("arxiph.test.cred-id", &seq.to_be_bytes()).to_vec();
        let cred_key = blake3::derive_key("arxiph.test.cred-key", &seq.to_be_bytes());
        self.credentials
            .lock()
            .unwrap()
            .insert(cred_id.clone(), cred_key);
        let id = URL_SAFE_NO_PAD.encode(&cred_id);
        Ok(json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": { "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"), "publicKeyAlgorithm": -7 },
            "clientExtensionResults": { "prf": { "enabled": true } },
        })
        .to_string())
    }

    fn get(&self, request_json: &str) -> Result<String, PasskeyError> {
        let req: Value = serde_json::from_str(request_json)
            .map_err(|_| PasskeyError::Failed("invalid get json".to_owned()))?;
        let credentials = self.credentials.lock().unwrap();
        let (cred_id, cred_key) = req["allowCredentials"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| URL_SAFE_NO_PAD.decode(c["id"].as_str()?).ok())
            .find_map(|id| credentials.get(&id).map(|key| (id, *key)))
            .ok_or_else(|| PasskeyError::Failed("no matching credential".to_owned()))?;
        let eval_first = req["extensions"]["prf"]["eval"]["first"]
            .as_str()
            .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
            .ok_or_else(|| PasskeyError::Failed("missing prf eval.first".to_owned()))?;
        let prf = blake3::keyed_hash(&cred_key, &eval_first);
        let id = URL_SAFE_NO_PAD.encode(&cred_id);
        Ok(json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"),
                "authenticatorData": URL_SAFE_NO_PAD.encode([0u8; 37]),
                "signature": URL_SAFE_NO_PAD.encode([0u8; 64]),
            },
            "clientExtensionResults": { "prf": { "results": { "first": URL_SAFE_NO_PAD.encode(prf.as_bytes()) } } },
        })
        .to_string())
    }
}

/// Loopback hosted-auth stub answering every request with `status` and `body`; returns the
/// base URL and the request lines it saw.
async fn start_auth_stub(status: &'static str, body: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let base_url = format!("http://{}", listener.local_addr().expect("stub addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read the headers, then the declared body.
            loop {
                let Ok(n) = sock.read(&mut chunk).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf);
            log.lock()
                .unwrap()
                .push(text.lines().next().unwrap_or_default().to_owned());
            let resp = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    (base_url, seen)
}

/// The enrolled scripted security key of a test vault.
struct SecurityKey {
    key: Arc<dyn PasskeyAuthenticator>,
    cred: Vec<u8>,
}

impl SecurityKey {
    fn gate(&self) -> PasskeyPrfKeyGate {
        let diag: Arc<dyn PasskeyAuthenticator> =
            Arc::new(DiagnosticPasskeyAuthenticator::new(Arc::clone(&self.key)));
        PasskeyPrfKeyGate::new("arxiph-fido2", "FIDO2 Hardware Security Key", RP_ID, diag)
            .expect("gate")
            .with_credential_id(self.cred.clone())
    }

    /// Unlock `vault` with this key on the CTAP HID thread (the production path).
    async fn unlock(&self, vault: &Arc<ArxiphVault>) {
        let unlocking = Arc::clone(vault);
        let unlock_gate = self.gate();
        ctap_hid_executor()
            .run(move || unlocking.unlock_with_key_gate(&unlock_gate).map(|_| ()))
            .await
            .expect("HID job")
            .expect("security key unlock");
        assert!(!vault.privatebase().is_locked());
    }
}

/// Open a throwaway vault, give it a master password plus an enrolled security key, lock it,
/// and unlock it with the security key on the CTAP HID thread (the production path).
async fn passkey_unlocked_vault(
    tmp: &TempDir,
    slot: &str,
    auth_base_url: &str,
) -> (Arc<ArxiphVault>, SecurityKey) {
    let vault = Arc::new(
        ArxiphVault::open(
            tmp.path().join(format!("{slot}.db")),
            VaultOpenOptions::new("Personal")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .with_privatebase_options(
                    Options::new()
                        .keystore(QuickstartKeystore::InMemoryTest)
                        .key_slot(slot)
                        .network_enabled(false)
                        .lan_discovery(false)
                        .ephemeral(true),
                ),
        )
        .await
        .expect("open throwaway vault"),
    );
    let password = secret_string(MASTER_PASSWORD.to_owned());
    vault
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure master password");

    let key: Arc<dyn PasskeyAuthenticator> = Arc::new(FakeSecurityKey::default());
    let cred = create_prf_credential_for_enrollment(key.as_ref(), RP_ID, "Personal")
        .expect("create credential");
    let security_key = SecurityKey { key, cred };
    UnlockController::enroll_passkey_prf(
        vault.privatebase(),
        &security_key.gate(),
        Some(&password),
    )
    .expect("enroll security key");

    // Hosted auth pointed at the loopback stub, configured before the unlock like a real launch
    // of a device that signed in earlier (`configure_hosted_sign_in` then treats it as done).
    vault
        .privatebase()
        .auth()
        .configure(
            AuthConfig::new(
                DEFAULT_PRIVATEBASE_APP_ID,
                DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
            )
            .expect("auth config")
            .with_base_url(auth_base_url),
        )
        .expect("configure hosted auth");

    vault.lock().expect("lock vault");
    assert!(vault.privatebase().is_locked());
    security_key.unlock(&vault).await;
    (vault, security_key)
}

fn hosted_setup() -> ContactsSetup {
    ContactsSetup {
        app_id_hex: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
        publishable_key: DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY.to_owned(),
        handles_base_url: Some("http://127.0.0.1:9".to_owned()),
        auth: ContactsAuth::Hosted { passkey: None },
    }
}

fn drain(inbox: &WorkerInbox) -> Vec<WorkerEvent> {
    let mut events = Vec::new();
    inbox.drain_into(&mut events);
    events
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_unlock_then_email_sign_in_reaches_the_sign_in_service() {
    let tmp = TempDir::new().expect("tempdir");
    let (auth_url, seen) = start_auth_stub(
        "200 OK",
        json!({
            "otp_id": "0123456789abcdef0123456789abcdef",
            "channel": "email",
            "expires_at": 4_102_444_800_u64,
            "resend_after_secs": 30,
        })
        .to_string(),
    )
    .await;
    let (vault, _key) = passkey_unlocked_vault(&tmp, "passkey-then-email", &auth_url).await;

    let inbox = WorkerInbox::new();
    let mut state = ContactsWorkerState::default();
    on_vault_unlocked(&vault, hosted_setup(), &mut state, &inbox).await;
    let loaded = drain(&inbox);
    let account = loaded
        .iter()
        .find_map(|e| match e {
            WorkerEvent::Contacts(ContactsEvent::Loaded(snap)) => Some(snap.account.clone()),
            _ => None,
        })
        .expect("contacts snapshot after passkey unlock");
    assert!(
        account.configured,
        "hosted auth attached after passkey unlock"
    );
    assert!(
        !loaded
            .iter()
            .any(|e| matches!(e, WorkerEvent::Contacts(ContactsEvent::Error { .. }))),
        "attach after passkey unlock must not error: {loaded:?}"
    );

    let _ = handle_contacts_command(
        Some(&vault),
        ContactsCommand::StartEmailSignIn {
            email: "owner@example.com".to_owned(),
        },
        &mut state,
        &inbox,
    )
    .await;
    let events = drain(&inbox);
    assert!(
        events.iter().any(|e| matches!(
            e,
            WorkerEvent::Contacts(ContactsEvent::EmailCodeSent { .. })
        )),
        "email code must be requested after a passkey unlock; saw {events:?}"
    );
    let requests = seen.lock().unwrap().clone();
    assert!(
        requests
            .iter()
            .any(|l| l.starts_with("POST ") && l.contains("/otp/start")),
        "request reached the sign-in service: {requests:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_in_service_errors_are_not_reported_as_connection_problems() {
    let tmp = TempDir::new().expect("tempdir");
    let (auth_url, _) = start_auth_stub(
        "403 Forbidden",
        json!({
            "error": "method_disabled",
            "code": "PB_AUTH_METHOD_DISABLED",
            "message": "email_otp is off",
            "hint": "",
        })
        .to_string(),
    )
    .await;
    let (vault, _key) = passkey_unlocked_vault(&tmp, "passkey-then-email-refused", &auth_url).await;
    let inbox = WorkerInbox::new();
    let mut state = ContactsWorkerState::default();
    on_vault_unlocked(&vault, hosted_setup(), &mut state, &inbox).await;
    let _ = drain(&inbox);

    let _ = handle_contacts_command(
        Some(&vault),
        ContactsCommand::StartEmailSignIn {
            email: "owner@example.com".to_owned(),
        },
        &mut state,
        &inbox,
    )
    .await;
    let (message, code) = drain(&inbox)
        .into_iter()
        .find_map(|e| match e {
            WorkerEvent::Contacts(ContactsEvent::Error { message, code }) => Some((message, code)),
            _ => None,
        })
        .expect("refused sign-in reports an error");
    let code = code.expect("Private Base code kept on the event");
    assert!(
        (8200..=8226).contains(&code),
        "hosted-auth code, got E{code}"
    );
    assert_ne!(
        message, CONNECTION_MESSAGE,
        "a service answer (E{code}) is not a connection problem"
    );
}

/// Events of one attach: the contacts snapshot's account must be configured (hosted auth and
/// handles attached) and nothing may report an error (the owner saw `E1000` mapped to
/// "Something went wrong" and "Sign in to Private Base to use handles").
fn assert_attached(events: &[WorkerEvent], when: &str) {
    let errors: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, WorkerEvent::Contacts(ContactsEvent::Error { .. })))
        .collect();
    assert!(errors.is_empty(), "{when}: attach reported {errors:?}");
    let account = events
        .iter()
        .find_map(|e| match e {
            WorkerEvent::Contacts(ContactsEvent::Loaded(snap)) => Some(snap.account.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{when}: no contacts snapshot in {events:?}"));
    assert!(account.configured, "{when}: account card not attached");
}

/// The handles engine answers, and the handle's single `configure()` was already used by the
/// attach (a further one is Private Base's `E1000`).
fn assert_handles_engine_works(vault: &ArxiphVault, when: &str) {
    HandleService::new(vault)
        .mine()
        .unwrap_or_else(|err| panic!("{when}: handle engine: {err:?}"));
    HandleService::new(vault)
        .directory_status()
        .unwrap_or_else(|err| panic!("{when}: directory status: {err:?}"));
    let again = vault
        .privatebase()
        .handles()
        .configure(privatebase::HandlesConfig::default())
        .expect_err("handles configured once by the attach");
    assert_eq!(privatebase::error_code(&again), 1000, "{when}: {again}");
}

/// What the worker's lock path does to the contacts state (`detach_contacts`).
fn detach(vault: &ArxiphVault, state: &mut ContactsWorkerState) {
    if let Some(id) = state.notice_subscription.take() {
        let _ = arxiph_store::contacts::setup::unsubscribe_contact_notices(vault, id);
    }
    state.detach_auth();
    state.wipe();
}

/// Contacts commands the worker can run between a security-key unlock (HID thread) and its
/// queued `CompleteUnlock`: Settings › Account's refreshes and the Handles display watch.
async fn run_refreshes(
    vault: &Arc<ArxiphVault>,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
) {
    for cmd in [ContactsCommand::Refresh, ContactsCommand::RefreshAccount] {
        let _ = handle_contacts_command(Some(vault), cmd, state, inbox).await;
    }
}

/// Owner report 2027-01-02 (launch, security-key unlock, Auto Unlock armed): refreshes ran in
/// the gap before the attach and built Private Base's handles engines without hosted auth, so
/// the attach's `handles().configure()` failed with `E1000` and the handle card showed "Sign in
/// to Private Base to use handles" with "Claim @sky". A duplicate attach (Auto Unlock racing the
/// manual unlock) must be a no-op.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn security_key_unlock_then_auto_unlock_configures_handles_once() {
    let tmp = TempDir::new().expect("tempdir");
    let (auth_url, _) = start_auth_stub("200 OK", "{}".to_owned()).await;
    let (vault, _key) = passkey_unlocked_vault(&tmp, "attach-once-auto", &auth_url).await;
    let inbox = WorkerInbox::new();
    let mut state = ContactsWorkerState::default();

    run_refreshes(&vault, &mut state, &inbox).await;
    let early = drain(&inbox);
    assert!(
        early.is_empty(),
        "refreshes before the attach must neither build engines nor show a signed-out card: {early:?}"
    );

    // `CompleteUnlock` of the manual unlock, then the racing Auto Unlock's.
    on_vault_unlocked(&vault, hosted_setup(), &mut state, &inbox).await;
    assert_attached(&drain(&inbox), "first attach");
    on_vault_unlocked(&vault, hosted_setup(), &mut state, &inbox).await;
    assert_attached(&drain(&inbox), "duplicate attach");
    assert_handles_engine_works(&vault, "after duplicate attach");
}

/// Owner report 2027-01-02 08:44: lock then master-password unlock in the same process failed
/// the attach with `E1000` (Account card signed out, handle stuck on "Publishing…"). Any number
/// of lock/unlock cycles, with any mix of methods, must re-attach cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_unlock_cycles_with_password_and_security_key_keep_handles_attached() {
    let tmp = TempDir::new().expect("tempdir");
    let (auth_url, _) = start_auth_stub("200 OK", "{}".to_owned()).await;
    let (vault, key) = passkey_unlocked_vault(&tmp, "attach-cycles", &auth_url).await;
    let inbox = WorkerInbox::new();
    let mut state = ContactsWorkerState::default();
    on_vault_unlocked(&vault, hosted_setup(), &mut state, &inbox).await;
    assert_attached(&drain(&inbox), "launch unlock");

    let password = secret_string(MASTER_PASSWORD.to_owned());
    for (cycle, with_password) in [true, false, true, false].into_iter().enumerate() {
        let when = format!(
            "cycle {cycle} ({})",
            if with_password {
                "master password"
            } else {
                "security key"
            }
        );
        vault.lock().expect("lock");
        detach(&vault, &mut state);
        let _ = drain(&inbox);
        if with_password {
            vault
                .unlock_with_password(&password)
                .expect("password unlock");
        } else {
            key.unlock(&vault).await;
        }
        run_refreshes(&vault, &mut state, &inbox).await;
        let _ = drain(&inbox);
        on_vault_unlocked(&vault, hosted_setup(), &mut state, &inbox).await;
        assert_attached(&drain(&inbox), &when);
        assert_handles_engine_works(&vault, &when);
    }
}
