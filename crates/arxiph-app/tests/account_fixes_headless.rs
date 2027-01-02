// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless tests for the Settings › Account / Security owner reports (branch
//! `handles-account-fixes`): live handle publication, directory status that is never a fake
//! zero quota, the signed-in account identity, per-device sign-in copy, the Recovery Kit action
//! driven by Private Base's `kit_available_here`, and addressing a Send to an `@handle` on the
//! phone layout.
//!
//! No worker and no keychain: scenes and `apply_contacts_event` drive `AppState` directly.

#![forbid(unsafe_code)]

use arxiph_app::contacts_dispatch::apply_contacts_event;
use arxiph_app::contacts_scenes::{
    demo_recovery_status, scene_responsive_phone_sends_created, scene_settings_account_claim,
    scene_settings_account_handle, scene_settings_account_publishing,
    scene_settings_account_signed_out, scene_settings_account_synced_handle_signed_out,
    scene_settings_security_kit_confirmed, scene_settings_security_kit_elsewhere_dark,
    scene_settings_security_kit_here,
};
use arxiph_app::contacts_state::ContactsEvent;
use arxiph_app::contacts_strings as strings;
use arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE;
use arxiph_app::views::recovery_center::{
    KIT_ELSEWHERE_TEXT, KIT_VIEW_CONFIRM_LABEL, KIT_VIEW_LABEL, KitAction,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_store::contacts::{HandleDirectoryStatus, LookupStatus, MyHandleSummary};
use rune::{Env, Runtime};

fn runtime(scene: fn(&mut AppState), size: (f32, f32)) -> Runtime<AppState> {
    let mut state = AppState::default();
    scene(&mut state);
    let mut rt = build_app(state)
        .headless_runtime(size, Env::new(true, 2.0))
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

/// Every text on screen (including text inside buttons and pills), joined.
fn screen_text(rt: &Runtime<AppState>) -> String {
    rt.elements()
        .iter()
        .filter(|el| !el.exiting)
        .filter_map(|el| el.text.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn text_of(rt: &Runtime<AppState>, key: &str) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .and_then(|el| el.text)
}

fn has_exact_text(rt: &Runtime<AppState>, wanted: &str) -> bool {
    rt.elements()
        .iter()
        .any(|el| !el.exiting && el.text.as_deref() == Some(wanted))
}

fn emit(rt: &mut Runtime<AppState>, ev: ContactsEvent) {
    rt.update(move |s, tx| {
        let now = s.clock;
        apply_contacts_event(s, ev, now, tx);
    });
    settle(rt);
}

// ── Problem 3: which account is signed in ───────────────────────────────────────────────────

#[test]
fn signed_in_card_shows_account_email_and_follows_session_live() {
    let mut rt = runtime(scene_settings_account_handle, DEFAULT_WINDOW_SIZE);
    assert_eq!(
        text_of(&rt, "settings/account/identity-text").as_deref(),
        Some("sky@example.com")
    );

    // Passkey session without an email: stable label, not blank.
    emit(
        &mut rt,
        ContactsEvent::AccountSessionChanged {
            signed_in: true,
            email: None,
        },
    );
    assert_eq!(
        text_of(&rt, "settings/account/identity-text").as_deref(),
        Some(strings::ACCOUNT_IDENTITY_PASSKEY)
    );

    // Signed out elsewhere (expiry, revocation): the card follows without lock/unlock.
    emit(
        &mut rt,
        ContactsEvent::AccountSessionChanged {
            signed_in: false,
            email: None,
        },
    );
    assert!(rt.find("settings/account/identity-row").is_none());
    assert!(rt.find("settings/account/email-input").is_some());
}

// ── Problem 4: sign-in is per device ────────────────────────────────────────────────────────

#[test]
fn signed_out_device_with_synced_handle_says_it_needs_its_own_sign_in() {
    let rt = runtime(
        scene_settings_account_synced_handle_signed_out,
        DEFAULT_WINDOW_SIZE,
    );
    assert!(rt.find("settings/account/device-needs-sign-in").is_some());
    assert!(screen_text(&rt).contains(strings::ACCOUNT_DEVICE_NEEDS_SIGN_IN));

    // No handle yet: no per-device notice (nothing synced to explain).
    let rt = runtime(scene_settings_account_signed_out, DEFAULT_WINDOW_SIZE);
    assert!(rt.find("settings/account/device-needs-sign-in").is_none());
    // Signed in: not shown either.
    let rt = runtime(scene_settings_account_handle, DEFAULT_WINDOW_SIZE);
    assert!(rt.find("settings/account/device-needs-sign-in").is_none());
}

// ── Problem 1: "Publishing…" must turn "Active" live ────────────────────────────────────────

#[test]
fn publishing_pill_flips_to_active_when_snapshot_reports_published() {
    let mut rt = runtime(scene_settings_account_publishing, DEFAULT_WINDOW_SIZE);
    let pill = screen_text(&rt);
    assert!(pill.contains(strings::HANDLE_PUBLISHING));
    assert!(pill.contains(strings::DIRECTORY_CHECKING));

    // What the worker's automatic directory check pushes once the monitor saw the binding.
    emit(
        &mut rt,
        ContactsEvent::DirectoryStatus(HandleDirectoryStatus {
            last_check_unix_secs: Some(1_790_000_000),
            alarm: None,
            lookups_left: 0,
        }),
    );
    emit(
        &mut rt,
        ContactsEvent::MyHandleUpdated(Some(MyHandleSummary {
            handle: "sky".to_owned(),
            published: true,
            claimed_at_unix_secs: 1_790_000_000,
        })),
    );
    let after = screen_text(&rt);
    assert!(!after.contains(strings::HANDLE_PUBLISHING), "{after}");
    assert!(after.contains(strings::HANDLE_ACTIVE));
    assert!(after.contains(strings::DIRECTORY_VERIFIED));
    assert!(
        !rt.state
            .unlocked()
            .expect("unlocked")
            .contacts
            .directory_checking
    );
}

// ── Problem 2: directory status, never a fake zero quota ────────────────────────────────────

#[test]
fn directory_card_never_shows_an_unknown_quota_as_zero() {
    // Signed in, no handle: nothing to check yet, said plainly.
    let rt = runtime(scene_settings_account_claim, DEFAULT_WINDOW_SIZE);
    assert_eq!(
        text_of(&rt, "settings/account/directory-hint").as_deref(),
        Some(strings::DIRECTORY_NEEDS_HANDLE)
    );

    // Signed in with a handle, never checked.
    let mut rt = runtime(scene_settings_account_publishing, DEFAULT_WINDOW_SIZE);
    emit(
        &mut rt,
        ContactsEvent::DirectoryStatus(HandleDirectoryStatus::default()),
    );
    let text = screen_text(&rt);
    assert!(text.contains(strings::DIRECTORY_NOT_CHECKED), "{text}");
    assert!(
        text.contains(strings::DIRECTORY_LOOKUPS_NOT_LOADED),
        "{text}"
    );
    assert!(!text.contains("0 lookups"), "{text}");
    assert!(!text.contains("connect requests left"), "{text}");

    // Checked, empty wallet: fetched on demand, still not "0".
    emit(
        &mut rt,
        ContactsEvent::DirectoryStatus(HandleDirectoryStatus {
            last_check_unix_secs: Some(1_790_000_000),
            alarm: None,
            lookups_left: 0,
        }),
    );
    assert_eq!(
        text_of(&rt, "settings/account/directory-lookups-text").as_deref(),
        Some(strings::DIRECTORY_LOOKUPS_ON_DEMAND)
    );

    // Tokens cached.
    let rt = runtime(scene_settings_account_handle, DEFAULT_WINDOW_SIZE);
    assert_eq!(
        text_of(&rt, "settings/account/directory-lookups-text").as_deref(),
        Some("196 ready on this device")
    );

    // Signed out with a synced handle: explains why there is no status instead of a pill.
    let rt = runtime(
        scene_settings_account_synced_handle_signed_out,
        DEFAULT_WINDOW_SIZE,
    );
    assert_eq!(
        text_of(&rt, "settings/account/directory-hint").as_deref(),
        Some(strings::DIRECTORY_NEEDS_SIGN_IN)
    );
}

// ── Additional scope 2: Recovery Kit action follows `kit_available_here` ────────────────────

#[test]
fn kit_action_is_derived_from_engine_recovery_status() {
    assert_eq!(KitAction::from_status(None), KitAction::Unknown);
    assert_eq!(
        KitAction::from_status(Some(&demo_recovery_status(true, false))),
        KitAction::View { confirmed: false }
    );
    assert_eq!(
        KitAction::from_status(Some(&demo_recovery_status(true, true))),
        KitAction::View { confirmed: true }
    );
    assert_eq!(
        KitAction::from_status(Some(&demo_recovery_status(false, false))),
        KitAction::Elsewhere { saved: false }
    );
}

#[test]
fn recovery_kit_card_three_states() {
    // Kit here, not confirmed.
    let rt = runtime(scene_settings_security_kit_here, DEFAULT_WINDOW_SIZE);
    assert!(rt.find("recovery-center/view-kit-btn").is_some());
    assert!(screen_text(&rt).contains(KIT_VIEW_CONFIRM_LABEL));
    assert!(rt.find("recovery-center/kit-elsewhere").is_none());

    // Kit here, confirmed.
    let rt = runtime(scene_settings_security_kit_confirmed, DEFAULT_WINDOW_SIZE);
    assert!(rt.find("recovery-center/view-kit-btn").is_some());
    let text = screen_text(&rt);
    assert!(text.contains(KIT_VIEW_LABEL));
    assert!(!text.contains(KIT_VIEW_CONFIRM_LABEL));

    // Joined device: no view/confirm action, one plain line, no raw error code.
    let rt = runtime(
        scene_settings_security_kit_elsewhere_dark,
        DEFAULT_WINDOW_SIZE,
    );
    assert!(rt.find("recovery-center/view-kit-btn").is_none());
    assert_eq!(
        text_of(&rt, "recovery-center/kit-elsewhere").as_deref(),
        Some(KIT_ELSEWHERE_TEXT)
    );
    let text = screen_text(&rt);
    assert!(!text.contains(KIT_VIEW_CONFIRM_LABEL));
    assert!(!text.contains("E7508"));
}

// ── Additional scope 1: address a Send to an @handle on the phone ───────────────────────────

#[test]
fn phone_created_send_can_be_addressed_to_a_handle_after_lookup() {
    let mut rt = runtime(scene_responsive_phone_sends_created, PHONE_VIEWPORT_SIZE);
    assert!(
        rt.find("sends/compact-share-contact-btn").is_some(),
        "phone Sends shows Send to a contact after creating a Send"
    );
    rt.click("sends/compact-share-contact-btn");
    settle(&mut rt);
    assert!(rt.find("share-contact/modal").is_some());

    rt.update(|s, _| {
        if let Some(m) = s
            .unlocked_mut()
            .and_then(|u| u.contacts.share_modal.as_mut())
        {
            m.recipient_edit.replace_text("@frank".to_owned());
        }
    });
    settle(&mut rt);
    // A handle that isn't a contact must be looked up before anything is sent.
    assert!(rt.find("share-contact/resolve-btn").is_some());
    assert!(
        rt.elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("share-contact/submit-btn"))
            .is_some_and(|e| e.disabled),
        "Share is disabled until the handle is looked up"
    );

    rt.click("share-contact/resolve-btn");
    settle(&mut rt);
    let modal = rt
        .state
        .unlocked()
        .and_then(|u| u.contacts.share_modal.as_ref())
        .expect("modal open");
    let (input, view) = modal.resolved.as_ref().expect("resolved");
    assert_eq!(input, "@frank");
    assert_eq!(view.status, LookupStatus::New);
    assert!(rt.find("share-contact/resolved-callout").is_some());
    assert!(screen_text(&rt).contains("@frank found."));
    assert!(
        rt.elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("share-contact/submit-btn"))
            .is_some_and(|e| !e.disabled),
        "Share enabled once the modal shows who @frank is"
    );

    // Editing the recipient drops the stale lookup.
    rt.update(|s, _| {
        if let Some(m) = s
            .unlocked_mut()
            .and_then(|u| u.contacts.share_modal.as_mut())
        {
            m.recipient_edit.replace_text("@frankie".to_owned());
        }
    });
    settle(&mut rt);
    assert!(rt.find("share-contact/resolve-btn").is_some());
}

// ── Owner 20:19: Contacts empty state follows sign-in live ──────────────────────────────────

fn contacts_empty_scene(signed_in: bool) -> fn(&mut AppState) {
    if signed_in {
        |state: &mut AppState| {
            arxiph_app::contacts_scenes::scene_contacts_empty_signed_out(state);
            if let Some(u) = state.unlocked_mut() {
                u.contacts.account.signed_in = true;
                u.contacts.account.email = Some("sky@example.com".to_owned());
                u.contacts.my_handle = Some(MyHandleSummary {
                    handle: "sky".to_owned(),
                    published: true,
                    claimed_at_unix_secs: 1_790_000_000,
                });
            }
        }
    } else {
        |state: &mut AppState| {
            arxiph_app::contacts_scenes::scene_contacts_empty_signed_out(state);
            if let Some(u) = state.unlocked_mut() {
                u.contacts.my_handle = Some(MyHandleSummary {
                    handle: "sky".to_owned(),
                    published: true,
                    claimed_at_unix_secs: 1_790_000_000,
                });
            }
        }
    }
}

#[test]
fn contacts_empty_state_for_signed_in_user_never_offers_sign_in() {
    let rt = runtime(contacts_empty_scene(true), DEFAULT_WINDOW_SIZE);
    let body = text_of(&rt, "contacts/empty-body").expect("empty body");
    assert!(body.contains("@sky"), "{body}");
    assert!(!body.contains("Sign in"), "{body}");
    let text = screen_text(&rt);
    assert!(!has_exact_text(&rt, strings::BTN_SIGN_IN), "{text}");
    assert!(text.contains(strings::CONTACTS_ADD));
    assert!(text.contains(strings::CONTACTS_ADD_IN_PERSON));
}

#[test]
fn contacts_empty_state_signed_out_device_with_synced_handle_and_live_flip() {
    let mut rt = runtime(contacts_empty_scene(false), DEFAULT_WINDOW_SIZE);
    assert_eq!(
        text_of(&rt, "contacts/empty-body").as_deref(),
        Some(strings::ACCOUNT_DEVICE_NEEDS_SIGN_IN),
        "no 'pick a handle' when a handle is already claimed"
    );
    assert!(has_exact_text(&rt, strings::BTN_SIGN_IN));

    // Sign-in finishing elsewhere (Settings, engine session restore) updates this screen live.
    emit(
        &mut rt,
        ContactsEvent::AccountSessionChanged {
            signed_in: true,
            email: Some("sky@example.com".to_owned()),
        },
    );
    let text = screen_text(&rt);
    assert!(!has_exact_text(&rt, strings::BTN_SIGN_IN), "{text}");
    assert!(text.contains(strings::CONTACTS_ADD));

    emit(
        &mut rt,
        ContactsEvent::AccountSessionChanged {
            signed_in: false,
            email: None,
        },
    );
    assert!(has_exact_text(&rt, strings::BTN_SIGN_IN));
}

// ── Owner 20:20: Sync now shows progress and a result ───────────────────────────────────────

#[test]
fn sync_now_shows_running_then_result() {
    use arxiph_app::views::sync_diagnostics::{SYNC_NOW_RUNNING, sync_now_done_text};

    assert_eq!(sync_now_done_text(100, 130), "Synced just now");
    assert_eq!(sync_now_done_text(100, 400), "Synced 5m ago");
    assert_eq!(sync_now_done_text(100, 7_300), "Synced 2h ago");

    let mut rt = runtime(
        arxiph_app::state::scene_settings_sync_no_vd,
        DEFAULT_WINDOW_SIZE,
    );
    assert!(rt.find("sync-diag/sync-now-result").is_none());
    rt.update(|s, _| {
        if let Some(u) = s.unlocked_mut() {
            u.sync_now_running = true;
        }
    });
    settle(&mut rt);
    assert!(screen_text(&rt).contains(SYNC_NOW_RUNNING));
    assert!(
        rt.elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("sync-diag/sync-now-btn"))
            .is_some_and(|e| e.disabled),
        "Sync Now is disabled while it runs"
    );

    rt.update(|s, _| {
        if let Some(u) = s.unlocked_mut() {
            u.sync_now_running = false;
            u.sync_now_result = Some(Err("Sync didn't finish: offline".to_owned()));
        }
    });
    settle(&mut rt);
    assert_eq!(
        text_of(&rt, "sync-diag/sync-now-result").as_deref(),
        Some("Sync didn't finish: offline")
    );
    assert!(!screen_text(&rt).contains(SYNC_NOW_RUNNING));
}

// ── Owner 20:24: offline Sends say why the Virtual Device can't be used ─────────────────────

#[test]
fn offline_send_explains_unavailable_virtual_device_with_code_and_retry() {
    let rt = runtime(
        arxiph_app::views_state::scene_views_sends_create_vd_unavailable,
        DEFAULT_WINDOW_SIZE,
    );
    assert_eq!(
        text_of(&rt, "sends/offline-disabled-note").as_deref(),
        Some("Offline Sends need your Virtual Device: unavailable (E5015).")
    );
    assert!(rt.find("sends/offline-retry-btn").is_some());

    // Signed out: the sign-in path, not Retry.
    let rt = runtime(
        arxiph_app::views_state::scene_views_sends_create_vd_sign_in,
        DEFAULT_WINDOW_SIZE,
    );
    assert!(rt.find("sends/offline-retry-btn").is_none());
    assert!(rt.find("sends/offline-sign-in-btn").is_some());
}

/// `E5029`: offline Sends explain that another vault holds the account's month, with no
/// countdown and no Retry (a retry is refused the same way).
#[test]
fn claimed_by_other_storage_offline_send_has_no_retry_or_countdown() {
    let rt = runtime(
        |state: &mut AppState| {
            arxiph_app::views_state::scene_views_sends_create_vd_unavailable(state);
            if let Some(u) = state.unlocked_mut() {
                let now = u.totp_now_unix_secs;
                if let Some(summary) = u.sync_summary.as_mut() {
                    summary.virtual_device.code = Some(5029);
                    summary.virtual_device.retry_after_unix_secs = Some(now + 3_600);
                }
            }
        },
        DEFAULT_WINDOW_SIZE,
    );
    assert_eq!(
        text_of(&rt, "sends/offline-disabled-note").as_deref(),
        Some(
            "Offline Sends need your Virtual Device. The included month for this account is in \
             use by another vault. (E5029)"
        )
    );
    assert!(rt.find("sends/offline-retry-after").is_none());
    assert!(rt.find("sends/offline-retry-btn").is_none());
}

// ── PB desk 20:43: a 429 is never retried at once ───────────────────────────────────────────

#[test]
fn rate_limited_virtual_device_shows_next_try_and_disables_retry() {
    use arxiph_app::views::sync_diagnostics::vd_retry_text;

    assert_eq!(vd_retry_text(None, 100), None);
    assert_eq!(vd_retry_text(Some(100), 100), None);
    assert_eq!(
        vd_retry_text(Some(130), 100).as_deref(),
        Some("Next try in 30s.")
    );
    assert_eq!(
        vd_retry_text(Some(460), 100).as_deref(),
        Some("Next try in 6m.")
    );

    let rt = runtime(
        |state: &mut AppState| {
            arxiph_app::views_state::scene_views_sends_create_vd_unavailable(state);
            if let Some(u) = state.unlocked_mut() {
                let now = u.totp_now_unix_secs;
                if let Some(summary) = u.sync_summary.as_mut() {
                    summary.virtual_device.code = Some(5017);
                    summary.virtual_device.retry_after_unix_secs = Some(now + 360);
                }
            }
        },
        DEFAULT_WINDOW_SIZE,
    );
    assert_eq!(
        text_of(&rt, "sends/offline-retry-after").as_deref(),
        Some("Next try in 6m.")
    );
    assert!(
        rt.elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("sends/offline-retry-btn"))
            .is_some_and(|e| e.disabled),
        "Retry waits for the rate limit instead of re-requesting"
    );
}
