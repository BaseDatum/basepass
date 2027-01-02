// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Email sign-in on one device: the owner sends the code, switches to Mail, and comes back.
//!
//! - the pending sign-in survives tearing down the view state (lock / scene rebuild) and a
//!   restart (vault closed and reopened), reopening at the code step with the email shown;
//! - an expired code is dropped and the card offers only "Send a new code";
//! - "Paste code" takes a six-digit code from the clipboard and rejects other text.
//!
//! Hermetic: temp dirs, Private Base's in-memory test keystore, a memory clipboard, and no
//! hosted auth. The code is "sent" by the workerless dispatch (Arxiph's offline stand-in for
//! the auth client) and recorded in the vault the way the worker records a sent code.

#![forbid(unsafe_code)]

use arxiph_app::contacts_dispatch::{apply_contacts_event, paste_email_code};
use arxiph_app::contacts_scenes::scene_settings_account_signed_out;
use arxiph_app::contacts_state::{ContactsEvent, parse_email_code};
use arxiph_app::contacts_strings as strings;
use arxiph_app::contacts_worker::{ContactsWorkerState, restore_pending_email_sign_in};
use arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE;
use arxiph_app::state::{NavSection, SettingsSection, VaultSession, demo_vault_state};
use arxiph_app::worker::{WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, build_app};
use arxiph_crypto::secret::{SecretString, secret_string};
use arxiph_store::hosted_sign_in::{PendingEmailSignIn, PendingEmailState};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use privatebase::{KdfProfile, Options, QuickstartKeystore};
use rune::{Env, Runtime};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "Email-Sign-In-Resume!2027";
const EMAIL: &str = "owner@example.com";
const OTP_ID: &str = "00112233445566778899aabbccddeeff";

fn runtime(scene: fn(&mut AppState)) -> Runtime<AppState> {
    let mut state = AppState::default();
    scene(&mut state);
    let mut rt = build_app(state)
        .headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 2.0))
        .strict_keys(true);
    settle(&mut rt);
    rt
}

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..8 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

fn shown(rt: &Runtime<AppState>, key: &str) -> bool {
    rt.elements()
        .iter()
        .any(|el| !el.exiting && el.key.as_deref() == Some(key))
}

fn rect(rt: &Runtime<AppState>, key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("{key} shown"))
        .rect
}

fn screen_text(rt: &Runtime<AppState>) -> String {
    rt.elements()
        .iter()
        .filter(|el| !el.exiting)
        .filter_map(|el| el.text.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn vault_options(slot: &str) -> VaultOpenOptions {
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
    let vault = ArxiphVault::open(tmp.path().join("personal.db"), vault_options(slot))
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
    let vault = ArxiphVault::open(tmp.path().join("personal.db"), vault_options(slot))
        .await
        .expect("reopen vault");
    vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock");
    vault
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// What the worker records after Private Base sends the code.
fn sent_code(now: u64) -> PendingEmailSignIn {
    PendingEmailSignIn {
        email: EMAIL.to_owned(),
        otp_id: secret_string(OTP_ID.to_owned()),
        expires_at_unix_secs: now + 600,
        resend_after_unix_secs: now + 30,
    }
}

/// Type the email and press "Sign in with email" (workerless: the code is "sent" offline).
fn send_code(rt: &mut Runtime<AppState>) {
    rt.update(|s, _| {
        if let Some(u) = s.unlocked_mut() {
            u.contacts.email_edit.replace_text(EMAIL.to_owned());
        }
    });
    settle(rt);
    rt.click("settings/account/email-btn");
    settle(rt);
    assert!(shown(rt, "settings/account/code-input"), "code step shows");
    assert!(
        !shown(rt, "settings/account/email-input"),
        "email field hides"
    );
}

/// Lock (dropping and zeroizing the whole unlocked view state, as backgrounding on iOS
/// does) and unlock into a fresh view state on the vault list.
fn lock_and_unlock(rt: &mut Runtime<AppState>, worker: &mut ContactsWorkerState) {
    rt.update(|s, tx| s.lock(tx));
    settle(rt);
    assert!(matches!(rt.state.session, VaultSession::Locked(_)));
    worker.wipe();
    rt.update(|s, _| {
        let mut unlocked = demo_vault_state("Personal Vault");
        unlocked.contacts.loaded = true;
        unlocked.contacts.account.configured = true;
        unlocked.contacts.account.methods.email_code = true;
        s.session = VaultSession::Unlocked(Box::new(unlocked));
        s.select_nav(NavSection::All);
    });
    settle(rt);
    let c = &rt.state.unlocked().expect("unlocked").contacts;
    assert!(c.email_code.is_none(), "the rebuilt view starts empty");
    assert!(!shown(rt, "settings/account/code-input"));
}

/// The worker's unlock step: read the vault and hand the events to the UI.
fn restore(
    rt: &mut Runtime<AppState>,
    vault: &ArxiphVault,
    worker: &mut ContactsWorkerState,
    now: u64,
) -> usize {
    let inbox = WorkerInbox::new();
    restore_pending_email_sign_in(vault, worker, &inbox, now);
    let mut events = Vec::new();
    inbox.drain_into(&mut events);
    let count = events.len();
    for event in events {
        let WorkerEvent::Contacts(ev) = event else {
            panic!("only contacts events expected");
        };
        rt.update(move |s, tx| {
            let now = s.clock;
            apply_contacts_event(s, ev, now, tx);
        });
    }
    settle(rt);
    count
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_sign_in_survives_view_teardown_and_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let slot = "email-sign-in-resume";
    let vault = create_vault(&tmp, slot).await;
    let mut rt = runtime(scene_settings_account_signed_out);
    let mut worker = ContactsWorkerState::default();

    send_code(&mut rt);
    let now = now_secs();
    vault
        .save_pending_email_sign_in(&sent_code(now))
        .expect("worker records the sent code");

    // (i) Switch to Mail: the app backgrounds, the vault locks, the view state is rebuilt.
    lock_and_unlock(&mut rt, &mut worker);
    assert_eq!(restore(&mut rt, &vault, &mut worker, now + 20), 1);
    assert_code_step(&rt, false);

    // (ii) iOS ends the app: the vault closes and reopens, then the owner unlocks.
    lock_and_unlock(&mut rt, &mut worker);
    assert!(vault.close().await, "vault closes");
    let vault = reopen_unlocked(&tmp, slot).await;
    assert_eq!(restore(&mut rt, &vault, &mut worker, now + 40), 1);
    assert_code_step(&rt, false);

    // A refresh while the code is on its way keeps the code step.
    rt.update(|s, tx| {
        let now = s.clock;
        let account = s.unlocked().expect("unlocked").contacts.account.clone();
        apply_contacts_event(s, ContactsEvent::AccountUpdated(account), now, tx);
    });
    settle(&mut rt);
    assert!(shown(&rt, "settings/account/code-input"));

    // "Use a different email" forgets it: nothing comes back after the next unlock.
    rt.click("settings/account/change-email-btn");
    settle(&mut rt);
    assert!(shown(&rt, "settings/account/email-input"));
    assert!(!shown(&rt, "settings/account/code-input"));
    vault
        .clear_pending_email_sign_in()
        .expect("worker drops it on cancel");
    lock_and_unlock(&mut rt, &mut worker);
    assert_eq!(restore(&mut rt, &vault, &mut worker, now + 60), 0);
    assert!(!shown(&rt, "settings/account/code-input"));
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_pending_sign_in_is_cleared_and_offers_a_new_code() {
    let tmp = TempDir::new().expect("tempdir");
    let slot = "email-sign-in-expiry";
    let vault = create_vault(&tmp, slot).await;
    let mut rt = runtime(scene_settings_account_signed_out);
    let mut worker = ContactsWorkerState::default();

    send_code(&mut rt);
    let now = now_secs();
    vault
        .save_pending_email_sign_in(&sent_code(now))
        .expect("worker records the sent code");

    // (iii) Back after the code ran out.
    lock_and_unlock(&mut rt, &mut worker);
    assert_eq!(restore(&mut rt, &vault, &mut worker, now + 600), 1);
    assert_code_step(&rt, true);
    assert!(
        matches!(
            vault.pending_email_sign_in(now).expect("read"),
            PendingEmailState::None
        ),
        "the expired code is dropped from the vault"
    );

    // It stays dropped: the next unlock finds nothing.
    lock_and_unlock(&mut rt, &mut worker);
    assert_eq!(restore(&mut rt, &vault, &mut worker, now + 601), 0);
    vault.close().await;
}

fn assert_code_step(rt: &Runtime<AppState>, expired: bool) {
    let state = &rt.state;
    let unlocked = state.unlocked().expect("unlocked");
    assert!(matches!(unlocked.nav, NavSection::Settings));
    assert_eq!(state.settings_section(), SettingsSection::Account);
    let c = &unlocked.contacts;
    assert_eq!(c.email_edit.text, EMAIL);
    assert!(c.email_code.is_some());
    assert_eq!(c.email_code_expired, expired);
    assert!(shown(rt, "settings/account/code-input"), "code field shows");
    assert!(shown(rt, "settings/account/resend-code-btn"));
    assert!(shown(rt, "settings/account/change-email-btn"));
    assert!(shown(rt, "settings/account/paste-code-btn"));
    // On the phone every code-step control fits inside the card (the action row wraps).
    let card = rect(rt, "settings/account/signin-card");
    for key in [
        "settings/account/code-field",
        "settings/account/verify-btn",
        "settings/account/paste-code-btn",
        "settings/account/resend-code-btn",
        "settings/account/change-email-btn",
    ] {
        let r = rect(rt, key);
        assert!(
            r[0] >= card[0] - 0.5 && r[0] + r[2] <= card[0] + card[2] + 0.5,
            "{key} {r:?} inside card {card:?}"
        );
    }
    let text = screen_text(rt);
    assert!(
        text.contains(&strings::ACCOUNT_CODE_SENT.replace("{name}", EMAIL)),
        "the email shows"
    );
    assert!(text.contains(strings::ACCOUNT_SEND_NEW_CODE));
    assert!(text.contains(strings::ACCOUNT_USE_DIFFERENT_EMAIL));
    assert_eq!(text.contains(strings::ACCOUNT_CODE_EXPIRED), expired);
}

#[test]
fn paste_code_accepts_only_a_code() {
    // (iv) The format check.
    for ok in ["123456", " 123456\n", "123 456", "123-456", "12 34 56"] {
        assert_eq!(parse_email_code(ok).as_deref(), Some("123456"), "{ok:?}");
    }
    for bad in [
        "",
        "12345",
        "1234567",
        "abcdef",
        "Your code is 123456",
        "123456 is your code",
        "https://link.arxiph.com/?c=123456",
        "123  456",
        "-123456",
        "123456-",
        "１２３４５６",
        "12345a",
    ] {
        assert_eq!(parse_email_code(bad), None, "{bad:?}");
    }
}

#[test]
fn paste_code_button_fills_a_valid_code_and_rejects_other_text() {
    let mut rt = runtime(scene_settings_account_signed_out);
    let clipboard = rune::clipboard::memory();
    rt.use_clipboard(&clipboard);
    send_code(&mut rt);

    // Other text: the field stays empty and nothing is sent.
    rt.update(|_, tx| tx.copy("call me at 555 0100"));
    settle(&mut rt);
    rt.click("settings/account/paste-code-btn");
    settle(&mut rt);
    let c = &rt.state.unlocked().expect("unlocked").contacts;
    assert!(c.email_code_edit.text.is_empty());
    assert!(c.email_code.is_some(), "still at the code step");
    assert!(!c.account.signed_in);

    // A code: filled and verified (the workerless dispatch signs in).
    rt.update(|_, tx| tx.copy("482 913"));
    settle(&mut rt);
    rt.click("settings/account/paste-code-btn");
    settle(&mut rt);
    let c = &rt.state.unlocked().expect("unlocked").contacts;
    assert!(c.account.signed_in, "the pasted code was verified");
    assert!(c.email_code.is_none());
}

#[test]
fn paste_ignores_a_code_when_no_code_step_is_open() {
    let mut rt = runtime(scene_settings_account_signed_out);
    rt.update(|s, tx| paste_email_code(s, "123456", tx));
    settle(&mut rt);
    let c = &rt.state.unlocked().expect("unlocked").contacts;
    assert!(c.email_code_edit.text.is_empty());
    assert!(!c.account.signed_in);
}
