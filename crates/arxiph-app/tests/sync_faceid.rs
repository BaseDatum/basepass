// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owner bugs: Sync & Devices reported "no virtual device" as an error and needed a manual
//! Refresh; Face ID never prompted on launch/foreground and enrollment saved without a scan.
//!
//! - No Virtual Device is the normal free peer-to-peer setup: neutral "Not set up", no error.
//! - Sync status refreshes automatically only while the panel is visible (no Refresh button).
//! - The automatic biometric prompt fires once per launch / foreground, never after a cancel.
//! - A failed or cancelled biometric scan never saves the biometric key (in-memory keystore and
//!   test biometric provider only; no OS keychain is touched).

#![forbid(unsafe_code)]

use std::sync::Arc;

use arxiph_app::onboarding_state::OnboardingStage;
use arxiph_app::state::{NavSection, SYNC_STATUS_POLL_SECS, SettingsSection, UnlockMethod};
use arxiph_app::worker::{
    VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox, biometric_gate_enrolled,
    enroll_biometric_unlock,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_crypto::secret::secret_string;
use arxiph_platform::unlock::{KdfTargetProfile, KeystoreBackendStatus, UnlockController};
use arxiph_store::{
    VD_CODE_CLAIMED_BY_OTHER_STORAGE, VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL,
    VIRTUAL_DEVICE_NOT_SET_UP_DETAIL as VD_NOT_SET_UP_DETAIL, VirtualDeviceAccess,
    VirtualDeviceAccessStatus,
};
use privatebase::{
    InMemoryKeystore, Keystore, Options, PrivateBase, QuickstartKeystore, TestBiometricOutcome,
    TestBiometricProvider,
};
use rune::{Env, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

fn stub_worker(state: &mut AppState) -> (WorkerInbox, UnboundedReceiver<WorkerCommand>) {
    let inbox = WorkerInbox::new();
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(tx, inbox.clone()));
    (inbox, rx)
}

fn drain(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<WorkerCommand> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        out.push(cmd);
    }
    out
}

fn count(cmds: &[WorkerCommand], pred: impl Fn(&WorkerCommand) -> bool) -> usize {
    cmds.iter().filter(|c| pred(c)).count()
}

/// Drive `AppState::poll` at test time `t` (offset far past the runtime's own frame clock so
/// frame-driven polls never look "due" and the test controls every interval).
fn poll_at(rt: &mut Runtime<AppState>, t: f64) {
    let now = 1.0e9 + t;
    rt.update(|s, tx| {
        let _ = s.poll(now, tx);
    });
    rt.frame(1.0 / 60.0);
}

fn text_of(rt: &Runtime<AppState>, key: &str) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .and_then(|el| el.text)
}

fn sync_panel_state() -> AppState {
    let mut state = AppState::default();
    arxiph_app::state::scene_settings_sync_no_vd(&mut state);
    state
}

#[test]
fn no_virtual_device_is_a_neutral_status_without_refresh_button() {
    let state = sync_panel_state();
    let summary = state
        .unlocked()
        .and_then(|u| u.sync_summary.clone())
        .expect("demo sync summary");
    assert!(summary.virtual_device_endpoint.is_none());
    assert_eq!(summary.badge, arxiph_store::SyncBadgeState::Synced);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    assert!(rt.find("sync-diag/status-card").is_some());
    assert!(
        rt.find("sync-diag/refresh-btn").is_none(),
        "manual Refresh button must be gone (status refreshes automatically)"
    );
    assert!(rt.find("sync-diag/sync-now-btn").is_some());
    assert_eq!(
        text_of(&rt, "sync-diag/vd-status").as_deref(),
        Some("Not set up")
    );
    assert_eq!(
        text_of(&rt, "sync-diag/vd-detail").as_deref(),
        Some(VD_NOT_SET_UP_DETAIL)
    );
    assert!(
        rt.find("sync-diag/blocking-callout").is_none(),
        "no Virtual Device must never show a needs-attention callout"
    );
    let tree = rt.accessibility_json().to_string().to_ascii_lowercase();
    assert!(
        !tree.contains("no virtual device"),
        "no error text for a missing VD"
    );
    assert!(!tree.contains("needs attention"));
}

/// Hosted Private Base Virtual Device states render as one plain line in the Virtual Device row;
/// only `Connected` / `GracePeriod` describe a copy, and no state is an error callout.
#[test]
fn hosted_virtual_device_status_renders_neutral_one_liners() {
    let cases = [
        (VirtualDeviceAccess::Connected, "Connected"),
        (VirtualDeviceAccess::GracePeriod, "Read-only"),
        (VirtualDeviceAccess::NotEnabled, "Not set up"),
        (VirtualDeviceAccess::SignInRequired, "Not set up"),
        (VirtualDeviceAccess::Unavailable, "Not connected"),
        (VirtualDeviceAccess::Revoked, "Not set up"),
        (VirtualDeviceAccess::NeedsPurchase, "Not set up"),
        (VirtualDeviceAccess::Unknown, "Not set up"),
    ];
    for (access, headline) in cases {
        let mut state = sync_panel_state();
        let summary = state
            .unlocked_mut()
            .and_then(|u| u.sync_summary.as_mut())
            .expect("demo sync summary");
        summary.virtual_device = VirtualDeviceAccessStatus {
            access,
            endpoint: Some("tls://vd.example.invalid:443".to_owned()),
            code: None,
            retry_after_unix_secs: None,
        };
        if access == VirtualDeviceAccess::Connected {
            summary.virtual_device_endpoint = Some("tls://vd.example.invalid:443".to_owned());
        }

        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);

        let (_, detail) = access.status_text(false);
        assert_eq!(
            text_of(&rt, "sync-diag/vd-status").as_deref(),
            Some(headline),
            "{access:?}"
        );
        assert_eq!(
            text_of(&rt, "sync-diag/vd-detail").as_deref(),
            Some(detail),
            "{access:?}"
        );
        assert!(
            !detail.contains('\n') && !detail.is_empty(),
            "{access:?}: one plain line"
        );
        assert!(
            rt.find("sync-diag/blocking-callout").is_none(),
            "{access:?}: a Virtual Device state never needs attention"
        );
    }
    assert_eq!(
        VirtualDeviceAccess::Unknown.status_text(false).1,
        VD_NOT_SET_UP_DETAIL
    );
}

/// `E5029`: the account's month is held by another vault. Sync & Devices says so, with no
/// "Next try in …" countdown even when the connect gate is holding; `E5013` keeps its countdown.
#[test]
fn virtual_device_claimed_by_other_storage_renders_text_without_countdown() {
    let render = |code: u32| {
        let mut state = sync_panel_state();
        let unlocked = state.unlocked_mut().expect("unlocked demo vault");
        unlocked.contacts.account.configured = true;
        unlocked.contacts.account.signed_in = true;
        let now = unlocked.totp_now_unix_secs;
        unlocked
            .sync_summary
            .as_mut()
            .expect("demo sync summary")
            .virtual_device = VirtualDeviceAccessStatus {
            access: VirtualDeviceAccess::Unavailable,
            endpoint: None,
            code: Some(code),
            retry_after_unix_secs: Some(now + 3_600),
        };
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
        (
            text_of(&rt, "sync-diag/vd-status"),
            text_of(&rt, "sync-diag/vd-detail").expect("Virtual Device detail"),
        )
    };

    let (headline, detail) = render(VD_CODE_CLAIMED_BY_OTHER_STORAGE);
    assert_eq!(headline.as_deref(), Some("Not connected"));
    assert_eq!(
        detail,
        format!("{VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL} (E5029)")
    );
    assert_eq!(
        VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL,
        "The included month for this account is in use by another vault."
    );
    assert!(!detail.contains("Next try"), "no countdown: {detail}");

    let (_, not_due) = render(5013);
    assert!(
        not_due.starts_with(VirtualDeviceAccess::Unavailable.status_text(true).1)
            && not_due.contains("(E5013)")
            && not_due.contains("Next try in"),
        "E5013 unchanged: {not_due}"
    );
}

fn sync_panel_with_vd(access: VirtualDeviceAccess, signed_in: bool) -> AppState {
    let mut state = sync_panel_state();
    let unlocked = state.unlocked_mut().expect("unlocked demo vault");
    unlocked.contacts.account.configured = true;
    unlocked.contacts.account.signed_in = signed_in;
    unlocked.contacts.account.methods.email_code = true;
    unlocked
        .sync_summary
        .as_mut()
        .expect("demo sync summary")
        .virtual_device = VirtualDeviceAccessStatus {
        access,
        endpoint: None,
        code: None,
        retry_after_unix_secs: None,
    };
    state
}

/// Signed out with `SignInRequired`: Sync & Devices offers the email sign-in inline (no passkey
/// sign-up, which would create an account without a verified contact); pressing it sends the
/// real `StartEmailSignIn` command. Signed in, or any other status: no sign-in card.
#[test]
fn sync_panel_offers_email_sign_in_only_when_the_virtual_device_needs_it() {
    use arxiph_app::contacts_state::ContactsCommand;

    let mut state = sync_panel_with_vd(VirtualDeviceAccess::SignInRequired, false);
    // Idle auto-lock would lock the vault once a worker is attached and frames settle.
    state.desktop.security.auto_lock_enabled = false;
    let (_inbox, mut rx) = stub_worker(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(rt.find("sync-diag/vd-signin-card").is_some());
    assert!(rt.find("settings/account/email-input").is_some());
    assert!(rt.find("settings/account/create-passkey-btn").is_none());
    assert_eq!(
        text_of(&rt, "settings/account/vd-pricing-notice").as_deref(),
        Some(arxiph_store::VIRTUAL_DEVICE_PRICING_NOTICE),
        "free-for-now notice precedes the email entry"
    );
    let _ = drain(&mut rx);

    rt.update(|s, _tx| {
        if let Some(u) = s.unlocked_mut() {
            u.contacts.email_edit.text = "user@example.com".to_owned();
        }
    });
    // The Sync & Devices page is taller than the window: bring the button on screen first.
    rt.update(|_s, tx| tx.scroll_into_view("settings/account/email-btn"));
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    rt.click("settings/account/email-btn");
    rt.frame(1.0 / 60.0);
    let sent = drain(&mut rx);
    assert!(
        sent.iter().any(|c| matches!(
            c,
            WorkerCommand::Contacts(ContactsCommand::StartEmailSignIn { email })
                if email == "user@example.com"
        )),
        "email sign-in must reach the worker: {sent:?}"
    );

    for (access, signed_in) in [
        (VirtualDeviceAccess::SignInRequired, true),
        (VirtualDeviceAccess::NotEnabled, false),
        (VirtualDeviceAccess::Connected, true),
        (VirtualDeviceAccess::Unknown, false),
    ] {
        let state = sync_panel_with_vd(access, signed_in);
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
        assert!(
            rt.find("sync-diag/vd-signin-card").is_none(),
            "{access:?} signed_in={signed_in}"
        );
    }
}

/// Create Send without a Virtual Device while signed out: the offline option explains why and
/// its "Sign in" button closes the dialog and opens Settings › Sync & Devices.
#[test]
fn create_send_without_virtual_device_links_to_sign_in() {
    let mut state = AppState::default();
    arxiph_app::views_state::scene_views_sends_create_disabled(&mut state);
    {
        let unlocked = state.unlocked_mut().expect("unlocked demo vault");
        unlocked.contacts.account.signed_in = false;
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device.access = VirtualDeviceAccess::SignInRequired;
        }
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(
        text_of(&rt, "sends/offline-disabled-note").as_deref(),
        Some("Needs a Virtual Device. Sign in with your email to add one.")
    );
    assert_eq!(
        text_of(&rt, "sends/vd-pricing-notice").as_deref(),
        Some(arxiph_store::VIRTUAL_DEVICE_PRICING_NOTICE)
    );
    rt.click("sends/offline-sign-in-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.settings_section(), SettingsSection::SyncAndDevices);
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| matches!(u.nav, NavSection::Settings)),
        "Sign in must open Settings"
    );
}

#[test]
fn sync_status_refreshes_automatically_only_while_panel_visible() {
    let mut state = sync_panel_state();
    // Idle auto-lock would lock the vault across the synthetic clock jumps below.
    state.desktop.security.auto_lock_enabled = false;
    let (_inbox, mut rx) = stub_worker(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    let _ = drain(&mut rx);

    let is_refresh = |c: &WorkerCommand| matches!(c, WorkerCommand::RefreshSyncStatus);

    assert!(
        rt.state.sync_panel_visible(),
        "panel visible: worker={} visible={} minimized={} section={:?} nav={:?}",
        rt.state.worker.is_some(),
        rt.state.desktop.window_visible,
        rt.state.desktop.window_minimized,
        rt.state.settings_section(),
        rt.state.unlocked().map(|u| u.nav.clone()),
    );
    poll_at(&mut rt, 10.0);
    assert_eq!(
        count(&drain(&mut rx), is_refresh),
        1,
        "first visible poll refreshes"
    );
    poll_at(&mut rt, 10.0 + SYNC_STATUS_POLL_SECS * 0.5);
    assert_eq!(
        count(&drain(&mut rx), is_refresh),
        0,
        "no refresh before the interval"
    );
    poll_at(&mut rt, 10.0 + SYNC_STATUS_POLL_SECS);
    assert_eq!(
        count(&drain(&mut rx), is_refresh),
        1,
        "refreshes every interval"
    );

    // Window hidden (minimized / backgrounded): no polling at all.
    rt.update(|s, _| s.desktop.window_minimized = true);
    for i in 1..=5 {
        poll_at(&mut rt, 20.0 + f64::from(i) * SYNC_STATUS_POLL_SECS);
    }
    assert_eq!(
        count(&drain(&mut rx), is_refresh),
        0,
        "hidden window never polls"
    );

    // Back to the foreground: immediate refresh.
    rt.update(|s, _| {
        s.desktop.window_minimized = false;
        s.on_foreground();
    });
    poll_at(&mut rt, 60.0);
    assert_eq!(
        count(&drain(&mut rx), is_refresh),
        1,
        "foreground refreshes immediately"
    );

    // Leaving the panel stops polling.
    rt.update(|s, _| s.select_nav(NavSection::All));
    let _ = drain(&mut rx);
    for i in 1..=5 {
        poll_at(&mut rt, 60.0 + f64::from(i) * SYNC_STATUS_POLL_SECS);
    }
    assert_eq!(
        count(&drain(&mut rx), is_refresh),
        0,
        "other views never poll sync"
    );

    // Other settings sections do not poll either.
    rt.update(|s, _| {
        s.select_nav(NavSection::Settings);
        s.set_settings_section(SettingsSection::Appearance);
    });
    let _ = drain(&mut rx);
    poll_at(&mut rt, 200.0);
    assert_eq!(count(&drain(&mut rx), is_refresh), 0);
}

fn vault_opened_locked() -> WorkerEvent {
    WorkerEvent::VaultOpened {
        vault_name: "Personal Vault".to_owned(),
        is_locked: true,
        is_first_run: false,
        onboarding_stage: OnboardingStage::Complete,
        parked_updates_count: 0,
        biometric_available: true,
        biometric_label: "Face ID".to_owned(),
        keystore_status: KeystoreBackendStatus::NativeHardware,
    }
}

fn biometric_enrolled() -> WorkerEvent {
    WorkerEvent::BiometricEnrollmentChanged {
        enrolled: true,
        message: String::new(),
    }
}

fn is_bio_unlock(c: &WorkerCommand) -> bool {
    matches!(c, WorkerCommand::UnlockBiometric)
}

fn locked_runtime() -> (
    Runtime<AppState>,
    WorkerInbox,
    UnboundedReceiver<WorkerCommand>,
) {
    let mut state = AppState::new_locked("Personal Vault");
    state.desktop.security.auto_lock_enabled = false;
    let (inbox, rx) = stub_worker(&mut state);
    let mut rt = build_app(state).headless_runtime((390.0, 844.0), Env::new(true, 3.0));
    rt.frame(0.0);
    (rt, inbox, rx)
}

#[test]
fn auto_biometric_fires_once_per_foreground_and_never_after_cancel() {
    let (mut rt, inbox, mut rx) = locked_runtime();

    // Launch: vault opens locked with Face ID enrolled -> exactly one automatic prompt, even
    // when launch and foreground deliver the open/enrollment events twice.
    inbox.push(vault_opened_locked());
    inbox.push(biometric_enrolled());
    poll_at(&mut rt, 1.0);
    inbox.push(vault_opened_locked());
    inbox.push(biometric_enrolled());
    poll_at(&mut rt, 1.1);
    poll_at(&mut rt, 1.2);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        1,
        "one prompt per launch"
    );
    assert_eq!(
        rt.state.locked().and_then(|l| l.unlock_method),
        Some(UnlockMethod::Biometric)
    );

    // User cancels Face ID: normal lock screen, no re-prompt loop.
    inbox.push(WorkerEvent::UnlockRejected {
        message: "Face ID cancelled. Try again, or use your PIN or master password.".to_owned(),
        rate_limited: false,
    });
    for i in 0..30 {
        poll_at(&mut rt, 2.0 + f64::from(i) * 0.1);
    }
    inbox.push(vault_opened_locked());
    inbox.push(biometric_enrolled());
    poll_at(&mut rt, 6.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        0,
        "cancel never re-prompts"
    );
    let locked = rt.state.locked().expect("still locked");
    assert!(!locked.unlocking);
    assert!(
        locked
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("cancelled"))
    );
    assert!(
        rt.find("lock/password").is_some(),
        "PIN / master password available"
    );
    assert!(
        rt.find("lock/biometric-btn").is_some(),
        "Face ID retry button shown"
    );

    // Manual retry from the button still works.
    rt.click("lock/biometric-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        1,
        "retry button prompts"
    );
    inbox.push(WorkerEvent::UnlockRejected {
        message: "Face ID cancelled.".to_owned(),
        rate_limited: false,
    });
    poll_at(&mut rt, 7.0);

    // App backgrounded (vault suspended) and foregrounded (reopened): one new prompt.
    inbox.push(WorkerEvent::VaultSuspended { closed: true });
    poll_at(&mut rt, 8.0);
    poll_at(&mut rt, 8.1);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        0,
        "never prompt while the vault is suspended"
    );
    inbox.push(vault_opened_locked());
    inbox.push(biometric_enrolled());
    poll_at(&mut rt, 9.0);
    inbox.push(biometric_enrolled());
    poll_at(&mut rt, 9.1);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        1,
        "one prompt per foreground"
    );
}

#[test]
fn auto_biometric_skips_manual_lock_and_unenrolled_vaults() {
    let (mut rt, inbox, mut rx) = locked_runtime();
    // Not enrolled: no prompt.
    inbox.push(vault_opened_locked());
    inbox.push(WorkerEvent::BiometricEnrollmentChanged {
        enrolled: false,
        message: String::new(),
    });
    poll_at(&mut rt, 1.0);
    poll_at(&mut rt, 1.1);
    assert_eq!(count(&drain(&mut rx), is_bio_unlock), 0);

    // A deliberate lock disarms the automatic prompt.
    rt.update(|s, tx| s.lock(tx));
    inbox.push(biometric_enrolled());
    poll_at(&mut rt, 2.0);
    poll_at(&mut rt, 2.1);
    assert_eq!(count(&drain(&mut rx), is_bio_unlock), 0);
}

async fn hermetic_pb(dir: &std::path::Path) -> PrivateBase {
    let ks: Arc<dyn Keystore> = Arc::new(InMemoryKeystore::new());
    let options = Options::new()
        .keystore(QuickstartKeystore::Custom(ks))
        .key_slot("sync-faceid-test")
        .lan_discovery(false)
        .relay_presence_discovery(false)
        .network_enabled(false);
    PrivateBase::open_with(dir.join("vault.db"), options)
        .await
        .expect("open hermetic PrivateBase")
}

#[tokio::test]
async fn enrollment_never_saves_when_biometric_scan_fails() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let pb = hermetic_pb(dir.path()).await;
    let password = secret_string("faience-eclipse-sync-faceid-2026!".to_owned());
    UnlockController::configure_master_password(&pb, &password, KdfTargetProfile::MobileLowMemory)
        .expect("configure master password");

    let provider = TestBiometricProvider::new();
    for (outcome, needle) in [
        (TestBiometricOutcome::UserCancelled, "cancelled"),
        (TestBiometricOutcome::AuthFailed, "not turned on"),
    ] {
        provider.set_next_outcome(outcome);
        let err = enroll_biometric_unlock(&pb, &password, "Personal Vault", "Face ID", &provider)
            .expect_err("failed scan must not enroll");
        assert!(err.contains(needle), "{outcome:?}: {err}");
        assert!(
            err.starts_with("Face ID"),
            "readable, labelled message: {err}"
        );
        assert!(err.len() <= 90, "message stays short: {err}");
        assert!(
            !biometric_gate_enrolled(&pb),
            "{outcome:?}: no biometric key may be saved"
        );
    }

    provider.set_next_outcome(TestBiometricOutcome::Allow);
    enroll_biometric_unlock(&pb, &password, "Personal Vault", "Face ID", &provider)
        .expect("successful scan enrolls");
    assert!(biometric_gate_enrolled(&pb));
    pb.close().await;
}

#[tokio::test]
async fn enrollment_with_wrong_master_password_saves_nothing() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let pb = hermetic_pb(dir.path()).await;
    let password = secret_string("faience-eclipse-sync-faceid-2026!".to_owned());
    UnlockController::configure_master_password(&pb, &password, KdfTargetProfile::MobileLowMemory)
        .expect("configure master password");
    let provider = TestBiometricProvider::new();
    let wrong = secret_string("not-the-master-password".to_owned());
    let err = enroll_biometric_unlock(&pb, &wrong, "Personal Vault", "Face ID", &provider)
        .expect_err("wrong password must not enroll");
    assert!(err.contains("Wrong master password"), "{err}");
    assert!(!biometric_gate_enrolled(&pb));
    pb.close().await;
}
