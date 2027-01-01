// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune verification suite for Handles, Contacts, Inbox, Share-by-Handle, Account
//! Settings, and Onboarding Handle Step (`contract-handles.md` §13, §14, H-14).
//!
//! Covers:
//! - All 17 named scenes in Dark, Light, Dark Increased Contrast, and Light Increased Contrast
//!   modes under `strict_keys(true)` with zero key warnings, zero layout overflow, zero retired
//!   Carnelian colors, zero continuous animation at rest, and `poll() == false` at rest.
//! - Compact 390×844 phone scenes with safe-area insets and 2.0× system text scale.
//! - Index-based contact row keys (never embedding contact IDs or handles) and trust pills.
//! - Neutral no-Virtual-Device share note shown when unconfigured and hidden when configured.
//! - Top-down Escape dismissal across stacked contacts modals.
//! - Sidebar Contacts row (after Shared Vaults, before Trash) with nested Inbox child row.
//! - Settings › Account tab positioned before About on desktop and phone.

#![forbid(unsafe_code)]

use arxiph_app::contacts_scenes::{
    scene_contacts_add_in_person, scene_contacts_add_lookup, scene_contacts_empty_signed_out,
    scene_contacts_inbox, scene_contacts_inbox_empty, scene_contacts_key_changed,
    scene_contacts_list, scene_contacts_share_item, scene_contacts_verify, scene_onboarding_handle,
    scene_responsive_phone_contacts, scene_responsive_phone_contacts_inbox,
    scene_responsive_phone_contacts_verify, scene_responsive_phone_sends_created,
    scene_responsive_phone_sends_share_handle, scene_responsive_phone_settings_account,
    scene_settings_account_claim, scene_settings_account_handle, scene_settings_account_publishing,
    scene_settings_account_signed_out, scene_settings_account_synced_handle_signed_out,
    scene_settings_security_kit_confirmed, scene_settings_security_kit_elsewhere_dark,
    scene_settings_security_kit_elsewhere_light, scene_settings_security_kit_here,
};
use arxiph_app::contacts_strings::{TRUST_KEY_CHANGED, TRUST_UNVERIFIED, TRUST_VERIFIED};
use arxiph_app::responsive_state::{MobileTab, PHONE_VIEWPORT_SIZE};
use arxiph_app::state::{SCENES, SettingsSection, ThemeOverride};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, NavSection, build_app};
use rune::{Color, Env, Key, KeyEvent, Mods, PaintCommand, Runtime, SnapshotFrame};

const NO_VD_NOTE_TAIL: &str = "Without a Virtual Device nothing is stored for them.";

type SceneCase = (&'static str, fn(&mut AppState), (f32, f32));
/// (scene name, builder, keys that must be on screen)
type PhoneCase = (&'static str, fn(&mut AppState), &'static [&'static str]);

const CONTACTS_SCENES: &[SceneCase] = &[
    (
        "contacts-empty-signed-out",
        scene_contacts_empty_signed_out,
        DEFAULT_WINDOW_SIZE,
    ),
    ("contacts-list", scene_contacts_list, DEFAULT_WINDOW_SIZE),
    (
        "contacts-add-lookup",
        scene_contacts_add_lookup,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "contacts-add-in-person",
        scene_contacts_add_in_person,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "contacts-verify",
        scene_contacts_verify,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "contacts-key-changed",
        scene_contacts_key_changed,
        DEFAULT_WINDOW_SIZE,
    ),
    ("contacts-inbox", scene_contacts_inbox, DEFAULT_WINDOW_SIZE),
    (
        "contacts-inbox-empty",
        scene_contacts_inbox_empty,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "contacts-share-item",
        scene_contacts_share_item,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-account-signed-out",
        scene_settings_account_signed_out,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-account-handle",
        scene_settings_account_handle,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-account-claim",
        scene_settings_account_claim,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "onboarding-handle",
        scene_onboarding_handle,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "responsive-phone-contacts",
        scene_responsive_phone_contacts,
        PHONE_VIEWPORT_SIZE,
    ),
    (
        "responsive-phone-contacts-inbox",
        scene_responsive_phone_contacts_inbox,
        PHONE_VIEWPORT_SIZE,
    ),
    (
        "responsive-phone-contacts-verify",
        scene_responsive_phone_contacts_verify,
        PHONE_VIEWPORT_SIZE,
    ),
    (
        "responsive-phone-settings-account",
        scene_responsive_phone_settings_account,
        PHONE_VIEWPORT_SIZE,
    ),
    (
        "settings-account-synced-handle-signed-out",
        scene_settings_account_synced_handle_signed_out,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-account-publishing",
        scene_settings_account_publishing,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-security-kit-elsewhere-dark",
        scene_settings_security_kit_elsewhere_dark,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-security-kit-elsewhere-light",
        scene_settings_security_kit_elsewhere_light,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-security-kit-here",
        scene_settings_security_kit_here,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "settings-security-kit-confirmed",
        scene_settings_security_kit_confirmed,
        DEFAULT_WINDOW_SIZE,
    ),
    (
        "responsive-phone-sends-created",
        scene_responsive_phone_sends_created,
        PHONE_VIEWPORT_SIZE,
    ),
    (
        "responsive-phone-sends-share-handle",
        scene_responsive_phone_sends_share_handle,
        PHONE_VIEWPORT_SIZE,
    ),
];

fn painted_texts(frame: &SnapshotFrame) -> Vec<String> {
    frame
        .snapshot
        .commands
        .iter()
        .filter_map(|cmd| match cmd {
            PaintCommand::Text(run) => Some(run.display[run.bytes.clone()].to_owned()),
            _ => None,
        })
        .collect()
}

fn join_painted_texts(frame: &SnapshotFrame) -> String {
    let mut out = String::new();
    for piece in painted_texts(frame) {
        if piece.is_empty() {
            continue;
        }
        if !out.is_empty()
            && !out.ends_with(char::is_whitespace)
            && !out.ends_with('-')
            && !piece.starts_with(char::is_whitespace)
        {
            out.push(' ');
        }
        out.push_str(&piece);
    }
    out
}

fn settle_runtime(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..8 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

fn linear_channel_to_srgb_u8(linear: f32) -> u8 {
    let clamped = linear.clamp(0.0, 1.0);
    let encoded = if clamped <= 0.003_130_8 {
        12.92 * clamped
    } else {
        1.055 * clamped.powf(1.0 / 2.4) - 0.055
    };
    (encoded.clamp(0.0, 1.0) * 255.0).round() as u8
}

fn is_banned_carnelian(color: Color) -> bool {
    if color.a <= 0.01 {
        return false;
    }
    let r = linear_channel_to_srgb_u8(color.r);
    let g = linear_channel_to_srgb_u8(color.g);
    let b = linear_channel_to_srgb_u8(color.b);
    r.abs_diff(200) <= 2 && g.abs_diff(75) <= 2 && b.abs_diff(49) <= 2
}

fn assert_no_carnelian_colors(frame: &SnapshotFrame, label: &str) {
    assert!(
        !is_banned_carnelian(frame.snapshot.clear_color),
        "[{label}] clear_color used retired Carnelian #c84b31: {:?}",
        frame.snapshot.clear_color
    );
    for cmd in &frame.snapshot.commands {
        let color = match cmd {
            PaintCommand::Fill { color, .. }
            | PaintCommand::Border { color, .. }
            | PaintCommand::Outline { color, .. }
            | PaintCommand::Caret { color, .. } => Some(*color),
            PaintCommand::Text(run) => Some(run.color),
            PaintCommand::Icon { tint, .. } | PaintCommand::Image { tint, .. } => *tint,
            _ => None,
        };
        if let Some(c) = color {
            assert!(
                !is_banned_carnelian(c),
                "[{label}] painted command used retired Carnelian #c84b31: {cmd:?}"
            );
        }
    }
}

fn assert_clean_frame_at_rest(rt: &mut Runtime<AppState>, window_size: (f32, f32), label: &str) {
    let warnings = rt.key_warnings().unwrap_or(&[]);
    assert!(
        warnings.is_empty(),
        "[{label}] unexpected Rune key warnings: {warnings:?}"
    );

    let elements = rt.elements();
    assert!(
        !elements.is_empty(),
        "[{label}] expected mounted elements in headless frame"
    );

    let (win_w, win_h) = window_size;
    for el in &elements {
        if el.exiting || el.virtual_extent {
            continue;
        }
        let [vx, vy, vw, vh] = el.visible;
        if vw <= 0.0 || vh <= 0.0 {
            continue;
        }
        assert!(
            vx >= -1.5 && vy >= -1.5 && (vx + vw) <= win_w + 1.5 && (vy + vh) <= win_h + 1.5,
            "[{label}] element {:?} visible rect {:?} overflows window {:?}",
            el.path,
            el.visible,
            window_size
        );
    }

    assert!(
        !rt.animating(),
        "[{label}] runtime must not animate at rest; reasons={:?}",
        rt.animating_reasons()
    );

    let snap = rt.frame_snapshot(0.0);
    assert_no_carnelian_colors(&snap, label);

    let mut poll_changed = true;
    rt.update(|s, tx| {
        let now = s.clock;
        poll_changed = s.poll(now, tx);
    });
    assert!(!poll_changed, "[{label}] poll() must return false at rest");
}

fn find_rect_by_key(rt: &Runtime<AppState>, target_key: &str) -> Option<[f32; 4]> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(target_key))
        .map(|el| el.rect)
}

fn open_distinct_modal_count(state: &AppState) -> usize {
    let Some(u) = state.unlocked() else {
        return 0;
    };
    let c = &u.contacts;
    usize::from(c.add_modal_open)
        + usize::from(c.key_changed_contact_id.is_some())
        + usize::from(c.confirm_remove_contact_id.is_some())
}

#[test]
fn contacts_scenes_render_clean_in_four_modes() {
    let registered_names: Vec<&str> = SCENES.iter().map(|&(name, _)| name).collect();
    let expected_names: Vec<&str> = CONTACTS_SCENES.iter().map(|&(name, _, _)| name).collect();
    assert!(
        registered_names.ends_with(&expected_names),
        "state::SCENES must append every contacts scene in order"
    );

    for &(scene_name, apply_scene, viewport) in CONTACTS_SCENES {
        for &(dark, ic, mode_tag) in &[
            (true, false, "dark"),
            (false, false, "light"),
            (true, true, "dark-contrast"),
            (false, true, "light-contrast"),
        ] {
            let mut state = AppState::default();
            apply_scene(&mut state);
            state.set_theme_override(Some(ThemeOverride {
                dark,
                increased_contrast: ic,
            }));

            let mut rt = build_app(state).headless_runtime(viewport, Env::new(dark, 2.0));
            rt.set_system_dark(dark);
            rt.set_system_increased_contrast(ic);
            rt.frame(0.0);
            settle_runtime(&mut rt);

            let label = format!("{scene_name}-{mode_tag}");
            assert_clean_frame_at_rest(&mut rt, viewport, &label);
        }

        // §13 also requires 2.0x text-scale clean layout for every contacts scene.
        let mut state = AppState::default();
        apply_scene(&mut state);
        let mut rt = build_app(state).headless_runtime(viewport, Env::new(true, 2.0));
        rt.set_system_text_scale(2.0);
        rt.frame(0.0);
        settle_runtime(&mut rt);
        assert_clean_frame_at_rest(&mut rt, viewport, &format!("{scene_name}-text-scale-2x"));
    }
}

#[test]
fn phone_contacts_scenes_fit_390_width() {
    assert_eq!(MobileTab::for_nav(&NavSection::Contacts), MobileTab::Sends);
    assert_eq!(
        MobileTab::for_nav(&NavSection::ContactsInbox),
        MobileTab::Sends
    );

    let safe_insets = [47.0, 0.0, 34.0, 0.0];
    let phone_cases: [PhoneCase; 4] = [
        (
            "responsive-phone-contacts",
            scene_responsive_phone_contacts,
            &["contacts/root", "responsive/bottom-tabs"],
        ),
        (
            "responsive-phone-contacts-inbox",
            scene_responsive_phone_contacts_inbox,
            &["inbox/root"],
        ),
        (
            "responsive-phone-contacts-verify",
            scene_responsive_phone_contacts_verify,
            &[
                "contacts/verify-modal",
                "contacts/verify-modal/code",
                "contacts-verify-qr-frame",
            ],
        ),
        (
            "responsive-phone-settings-account",
            scene_responsive_phone_settings_account,
            &["settings/account/handle-card"],
        ),
    ];

    for (name, apply_scene, required_keys) in phone_cases {
        for &(scale, scale_tag) in &[(1.0_f32, "1x"), (2.0_f32, "2x")] {
            let mut state = AppState::default();
            apply_scene(&mut state);

            let mut rt =
                build_app(state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 2.0));
            rt.set_safe_area(safe_insets);
            rt.set_system_text_scale(scale);
            rt.frame(0.0);
            settle_runtime(&mut rt);

            let label = format!("{name}-{scale_tag}");
            assert!(
                rt.find("workspace/split").is_none(),
                "[{label}] desktop SplitView must not mount at 390 pt width"
            );
            for key in required_keys {
                assert!(
                    rt.find(key).is_some(),
                    "[{label}] missing expected phone key {key:?}"
                );
            }
            assert_clean_frame_at_rest(&mut rt, PHONE_VIEWPORT_SIZE, &label);
        }
    }
}

#[test]
fn contacts_row_keys_and_trust_pills_present() {
    let mut state = AppState::default();
    scene_contacts_list(&mut state);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "contacts-list-keys");

    for key in [
        "contacts/root",
        "contacts/add-btn",
        "contacts/in-person-btn",
        "contacts/filter",
        "contacts/list",
        "contacts/inspector",
    ] {
        assert!(rt.find(key).is_some(), "missing contacts key {key:?}");
    }

    for idx in 0..5 {
        let row_key = format!("contacts/row/{idx}");
        let trust_key = format!("contacts/row/{idx}/trust");
        assert!(rt.find(&row_key).is_some(), "missing {row_key}");
        assert!(rt.find(&trust_key).is_some(), "missing {trust_key}");
    }

    // Security invariant (§11.5.4): keys never embed contact IDs, handles, or delivery IDs.
    let forbidden_key_substrings = ["515151515151", "alice", "bob", "carol", "dana", "erin"];
    for el in rt.elements() {
        for forbidden in forbidden_key_substrings {
            assert!(
                !el.path.to_ascii_lowercase().contains(forbidden),
                "element path {:?} leaked identifier {:?}",
                el.path,
                forbidden
            );
        }
    }

    let snap = rt.frame_snapshot(0.0);
    let rendered = join_painted_texts(&snap);
    for pill in [TRUST_VERIFIED, TRUST_UNVERIFIED, TRUST_KEY_CHANGED] {
        assert!(
            rendered.contains(pill),
            "expected trust pill text {pill:?} in contacts-list frame; got: {rendered}"
        );
    }
}

#[test]
fn share_modal_shows_no_vd_note_without_virtual_device() {
    let mut state = AppState::default();
    scene_contacts_share_item(&mut state);
    state.client_config.virtual_device = None;
    if let Some(u) = state.unlocked_mut() {
        u.sync_summary = None;
    }

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "share-modal-no-vd");

    for key in [
        "share-contact/modal",
        "share-contact/to",
        "share-contact/subject",
        "share-contact/note",
        "share-contact/submit-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing share modal key {key:?}");
    }

    let snap = rt.frame_snapshot(0.0);
    let rendered = join_painted_texts(&snap);
    assert!(
        rendered.contains(NO_VD_NOTE_TAIL),
        "expected neutral no-VD note in share modal without Virtual Device; got: {rendered}"
    );
}

#[test]
fn share_modal_hides_no_vd_note_with_virtual_device() {
    let mut state = AppState::default();
    scene_contacts_share_item(&mut state);
    state.client_config.virtual_device = Some("https://vd.test.invalid".to_owned());

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "share-modal-with-vd");

    assert!(rt.find("share-contact/modal").is_some());

    let snap = rt.frame_snapshot(0.0);
    let rendered = join_painted_texts(&snap);
    assert!(
        !rendered.contains(NO_VD_NOTE_TAIL),
        "no-VD note must be hidden when Virtual Device is configured; got: {rendered}"
    );
}

#[test]
fn escape_closes_contacts_modals_top_down() {
    let escape = KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    };

    // 1. Stacked distinct contacts modals close one layer per Escape press (3 -> 2 -> 1 -> 0).
    let mut state = AppState::default();
    scene_contacts_list(&mut state);
    if let Some(u) = state.unlocked_mut() {
        let first_id = u.contacts.contacts[0].contact_id.clone();
        u.contacts.add_modal_open = true;
        u.contacts.key_changed_contact_id = Some(first_id.clone());
        u.contacts.confirm_remove_contact_id = Some(first_id);
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert_eq!(open_distinct_modal_count(&rt.state), 3);

    for expected_remaining in [2, 1, 0] {
        rt.key(escape.clone());
        settle_runtime(&mut rt);
        assert_eq!(
            open_distinct_modal_count(&rt.state),
            expected_remaining,
            "Escape must dismiss exactly one contacts modal layer at a time"
        );
    }
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| !u.contacts.any_modal_open()),
        "all contacts modals should be closed after 3 Escape presses"
    );
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "escape-stacked-cleared");

    // 2. Verify confirmation dialog stacked over Verify modal closes before the parent Verify modal.
    let mut verify_state = AppState::default();
    scene_contacts_verify(&mut verify_state);
    if let Some(u) = verify_state.unlocked_mut() {
        u.contacts.verify_confirm_open = true;
    }
    let mut verify_rt =
        build_app(verify_state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    verify_rt.frame(0.0);
    settle_runtime(&mut verify_rt);

    verify_rt.key(escape.clone());
    settle_runtime(&mut verify_rt);
    assert!(
        verify_rt
            .state
            .unlocked()
            .is_some_and(|u| !u.contacts.verify_confirm_open),
        "first Escape must close verify confirmation dialog"
    );
    if verify_rt
        .state
        .unlocked()
        .is_some_and(|u| u.contacts.verify_contact_id.is_some())
    {
        verify_rt.key(escape.clone());
        settle_runtime(&mut verify_rt);
    }
    assert!(
        verify_rt
            .state
            .unlocked()
            .is_some_and(|u| !u.contacts.any_modal_open()),
        "Escape must close verify modal completely"
    );

    // 3. Share modal closes cleanly on Escape and unmounts share-contact/modal.
    let mut share_state = AppState::default();
    scene_contacts_share_item(&mut share_state);
    let mut share_rt =
        build_app(share_state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    share_rt.frame(0.0);
    settle_runtime(&mut share_rt);
    assert!(share_rt.find("share-contact/modal").is_some());

    share_rt.key(escape);
    settle_runtime(&mut share_rt);
    assert!(
        share_rt
            .state
            .unlocked()
            .is_some_and(|u| u.contacts.share_modal.is_none()),
        "Escape must close share_modal"
    );
    assert!(share_rt.find("share-contact/modal").is_none());
    assert_clean_frame_at_rest(&mut share_rt, DEFAULT_WINDOW_SIZE, "escape-share-closed");
}

#[test]
fn sidebar_contacts_row_and_inbox_child_present() {
    let mut state = AppState::default();
    scene_contacts_list(&mut state);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "sidebar-contacts");

    for key in [
        "sidebar/nav/shared-vaults",
        "sidebar/nav/contacts",
        "sidebar/contacts-children",
        "sidebar/inbox-guide",
        "sidebar/nav/contacts-inbox",
        "sidebar/nav/trash",
    ] {
        assert!(rt.find(key).is_some(), "missing sidebar key {key:?}");
    }

    let shared_y = find_rect_by_key(&rt, "sidebar/nav/shared-vaults").expect("shared-vaults")[1];
    let contacts_y = find_rect_by_key(&rt, "sidebar/nav/contacts").expect("contacts")[1];
    let inbox_y = find_rect_by_key(&rt, "sidebar/nav/contacts-inbox").expect("inbox")[1];
    let trash_y = find_rect_by_key(&rt, "sidebar/nav/trash").expect("trash")[1];

    assert!(
        shared_y < contacts_y && contacts_y < inbox_y && inbox_y < trash_y,
        "sidebar Vaults order must be Shared Vaults ({shared_y}) < Contacts ({contacts_y}) < Inbox ({inbox_y}) < Trash ({trash_y})"
    );

    // Navigating via the sidebar switches cleanly between Contacts and Inbox.
    rt.click("sidebar/nav/contacts-inbox");
    settle_runtime(&mut rt);
    assert_eq!(
        rt.state.unlocked().map(|u| &u.nav),
        Some(&NavSection::ContactsInbox)
    );
    assert!(rt.find("inbox/root").is_some());

    rt.click("sidebar/nav/contacts");
    settle_runtime(&mut rt);
    assert_eq!(
        rt.state.unlocked().map(|u| &u.nav),
        Some(&NavSection::Contacts)
    );
    assert!(rt.find("contacts/root").is_some());
}

#[test]
fn settings_account_tab_present_before_about() {
    // Desktop Settings segmented tab strip: Account sits before About.
    let mut state = AppState::default();
    scene_settings_account_handle(&mut state);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "settings-account-desktop");

    assert_eq!(rt.state.settings_section(), SettingsSection::Account);
    assert!(rt.find("settings/tabs").is_some());
    assert!(rt.find("settings/account/handle-card").is_some());
    assert!(rt.find("settings/account/link-card").is_some());
    assert!(rt.find("settings/account/directory-card").is_some());

    let elements = rt.elements();
    let find_tab_x = |name: &str| -> Option<f32> {
        elements
            .iter()
            .find(|el| {
                !el.exiting
                    && el.path.contains("settings%2Ftabs")
                    && (el.text.as_deref() == Some(name) || el.label.as_deref() == Some(name))
            })
            .map(|el| el.rect[0])
    };
    let account_x = find_tab_x("Account").expect("Account tab in settings/tabs");
    let about_x = find_tab_x("About").expect("About tab in settings/tabs");
    assert!(
        account_x < about_x,
        "Account tab (x={account_x}) must appear before About tab (x={about_x})"
    );

    // Compact phone Settings tab strip also places Account (index 5) before About (index 6).
    let mut phone_state = AppState::default();
    scene_responsive_phone_settings_account(&mut phone_state);
    let mut phone_rt =
        build_app(phone_state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 2.0));
    phone_rt.frame(0.0);
    settle_runtime(&mut phone_rt);
    assert_clean_frame_at_rest(&mut phone_rt, PHONE_VIEWPORT_SIZE, "settings-account-phone");
    assert!(
        phone_rt.find("settings/tab/5").is_some() && phone_rt.find("settings/tab/6").is_some(),
        "compact Settings tabs must include Account (5) before About (6)"
    );
}

#[test]
fn onboarding_handle_step_follows_contacts_events() {
    use arxiph_app::contacts_dispatch::apply_contacts_event;
    use arxiph_app::contacts_state::{ContactsEvent, HandleCheckView};
    use arxiph_app::onboarding_state::OnboardingStep;
    use arxiph_store::contacts::{AccountStatus, HandleCheck, MyHandleSummary, SignInMethods};

    // During onboarding the vault state lives in `ob.pending_vault`; contacts events must land
    // there and in `ob.handle`, or the handle step never reacts to sign-in or a claim.
    let mut state = AppState::default();
    scene_onboarding_handle(&mut state);
    if let Some(ob) = state.onboarding_mut() {
        ob.handle.checked = None;
        if let Some(pending) = ob.pending_vault.as_mut() {
            pending.contacts.account = AccountStatus::default();
        }
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    assert!(
        rt.find("onboarding/handle/input").is_none(),
        "signed out: no claim field"
    );

    rt.update(|s, tx| {
        let now = s.clock;
        let signed_in = AccountStatus {
            configured: true,
            signed_in: true,
            methods: SignInMethods {
                passkey: false,
                email_code: true,
            },
            passkey_authenticator: false,
            email: Some("sky@example.com".to_owned()),
        };
        apply_contacts_event(s, ContactsEvent::AccountUpdated(signed_in), now, tx);
        apply_contacts_event(
            s,
            ContactsEvent::HandleChecked {
                input: "sky".to_owned(),
                result: HandleCheck::Taken,
            },
            now,
            tx,
        );
    });
    settle_runtime(&mut rt);
    let ob = rt.state.onboarding().expect("still onboarding");
    assert!(
        ob.pending_vault
            .as_ref()
            .is_some_and(|v| v.contacts.account.signed_in)
    );
    assert_eq!(
        ob.handle.checked,
        Some(("sky".to_owned(), HandleCheckView::Taken))
    );
    assert!(
        rt.find("onboarding/handle/input").is_some(),
        "signed in: claim field shown"
    );

    rt.update(|s, tx| {
        let now = s.clock;
        apply_contacts_event(
            s,
            ContactsEvent::Error {
                message: "That handle is taken. Try another.".to_owned(),
                code: Some(6202),
            },
            now,
            tx,
        );
    });
    assert_eq!(
        rt.state
            .onboarding()
            .and_then(|o| o.handle.error_message.clone()),
        Some("That handle is taken. Try another.".to_owned())
    );

    rt.update(|s, tx| {
        let now = s.clock;
        let mine = MyHandleSummary {
            handle: "sky".to_owned(),
            published: true,
            claimed_at_unix_secs: 1,
        };
        apply_contacts_event(s, ContactsEvent::MyHandleUpdated(Some(mine)), now, tx);
    });
    settle_runtime(&mut rt);
    assert!(rt.find("onboarding/handle/claimed-handle").is_some());
    rt.click("onboarding/handle/skip-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Import)
    );
}

#[test]
fn inbox_password_required_shows_inline_prompt() {
    use arxiph_app::contacts_dispatch::apply_contacts_event;
    use arxiph_app::contacts_state::ContactsEvent;

    let mut state = AppState::default();
    scene_contacts_inbox(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    assert!(rt.find("inbox/password-input").is_none());

    // Private Base refuses to open a password-protected Send without its password (E7804)
    // before any preview exists: the inspector must ask for the password.
    rt.update(|s, tx| {
        let now = s.clock;
        apply_contacts_event(
            s,
            ContactsEvent::Error {
                message: "Something went wrong. Try again.".to_owned(),
                code: Some(7804),
            },
            now,
            tx,
        );
    });
    settle_runtime(&mut rt);
    let contacts = &rt.state.unlocked().expect("unlocked").contacts;
    assert_eq!(
        contacts.inbox_password_entry_id.as_deref(),
        Some("env-item-01")
    );
    assert!(
        contacts
            .error_message
            .as_deref()
            .is_some_and(|m| m.starts_with("This share is protected with a password.")),
        "got {:?}",
        contacts.error_message
    );
    assert!(rt.find("inbox/password-input").is_some());
    assert!(rt.find("inbox/password-open-btn").is_some());
}

#[test]
fn contact_share_lets_user_pick_the_item() {
    let mut state = AppState::default();
    scene_contacts_list(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.click("contacts/inspector/share-btn");
    settle_runtime(&mut rt);

    let first = {
        let modal = rt
            .state
            .unlocked()
            .and_then(|u| u.contacts.share_modal.as_ref())
            .expect("share modal opened from the contact");
        assert!(
            modal.item_picker.is_some(),
            "contact share shows the item picker"
        );
        assert!(
            modal.selected_contact_id.is_some(),
            "recipient fixed to the contact"
        );
        assert!(modal.pending_new_send.is_some());
        match &modal.subject {
            arxiph_app::contacts_state::ShareSubjectView::Item { item_id, .. } => *item_id,
            other => panic!("expected an item subject, got {other:?}"),
        }
    };
    assert!(rt.find("share-contact/item-filter").is_some());
    assert!(
        rt.find("share-contact/item/1").is_some(),
        "demo vault has several shareable items"
    );

    rt.click("share-contact/item/1");
    rt.frame(1.0 / 60.0);
    let modal = rt
        .state
        .unlocked()
        .and_then(|u| u.contacts.share_modal.as_ref())
        .expect("modal stays open");
    match &modal.subject {
        arxiph_app::contacts_state::ShareSubjectView::Item { item_id, .. } => {
            assert_ne!(*item_id, first, "picking another item changes the subject");
        }
        other => panic!("expected an item subject, got {other:?}"),
    }
    assert!(
        modal.pending_new_send.is_some(),
        "the new item's Send copy is built"
    );
    assert!(modal.selected_contact_id.is_some(), "recipient kept");
}
