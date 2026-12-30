// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wave 8 UI remediation visual, geometry, seam, and behavioral acceptance gate (`UI-3`).
//!
//! Enforces Contract §8.2 geometry tolerances, Owner Rulings #1–#5 (`UI-REVIEW-RULINGS.md`),
//! and every cross-lane seam fix from `lane-reports/W8-SEAM-REVIEW.md`:
//! - Desktop 3-pane proportions (`200 pt` sidebar | `300 pt` list | `>= 660 pt` detail)
//! - Flush `38 pt` window-drag strips (`sidebar/titlebar-drag`, `list/titlebar-drag`,
//!   `detail/titlebar-drag`, `lock/titlebar-drag`, `settings/titlebar-drag`)
//! - Brand marks (`20 pt` sidebar P2 mark, `56 pt` lock-screen & About P2 mark, `44 pt` detail
//!   monogram avatar)
//! - Sidebar IA (`VAULTS` with Personal + shared vaults + Trash, `KINDS` with Requests below
//!   Sends, `SECURITY` with Watchtower + Generator + Agent seats + Audit trail, footer Settings
//!   gear + Lock button)
//! - `detail/open-fill-btn` (`https://` URL open + concealed clipboard countdown + non-overlapping
//!   toast placement)
//! - `Settings` tabs (`Appearance` System/Dark/Light theme switch, `Security`, `Import & Export`
//!   embedded without duplicate drag strip, `About` with PQ summary) & `Cmd/Ctrl+,` routing
//! - Compact phone 4-tab bar, safe-area clearance, Export Vault push navigation, and Medium tablet
//!   full-width Generator/Settings layout

#![cfg(not(target_os = "ios"))]

use cipharx_app::responsive_state::{
    MOBILE_TOUCH_TARGET_PT, MobilePane, MobileTab, PHONE_VIEWPORT_SIZE, TABLET_VIEWPORT_SIZE,
    scene_responsive_phone_generator, scene_responsive_phone_list, scene_responsive_phone_settings,
    scene_responsive_tablet_split,
};
use cipharx_app::state::{
    AppState, NavSection, SettingsSection, ThemePreference, demo_vault_state, scene_lock_dark,
    scene_lock_light, scene_workspace_dark, scene_workspace_generator, scene_workspace_light,
    scene_workspace_settings,
};
use cipharx_app::{DEFAULT_WINDOW_SIZE, build_app};
use rune::{Env, Key, KeyEvent, Mods, Runtime};

const IPHONE_SAFE_AREA: [f32; 4] = [59.0, 0.0, 34.0, 0.0];

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
}

fn find_rect(rt: &Runtime<AppState>, target_key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(target_key))
        .map(|el| el.rect)
        .unwrap_or_else(|| panic!("missing expected element key {target_key:?}"))
}

fn assert_clean_frame(rt: &mut Runtime<AppState>, size: (f32, f32), label: &str) {
    let warnings = rt.key_warnings().unwrap_or(&[]);
    assert!(
        warnings.is_empty(),
        "[{label}] duplicate/invalid Rune sibling keys: {warnings:?}"
    );
    let elements = rt.elements();
    assert!(
        !elements.is_empty(),
        "[{label}] expected mounted elements in headless frame"
    );
    let (win_w, win_h) = size;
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
            size
        );
    }
    assert!(
        !rt.animating(),
        "[{label}] must not animate continuously at rest"
    );
}

#[test]
fn desktop_workspace_geometry_sidebar_ia_and_brand_marks() {
    for &(scene_name, apply_scene, dark) in &[
        (
            "workspace-dark",
            scene_workspace_dark as fn(&mut AppState),
            true,
        ),
        (
            "workspace-light",
            scene_workspace_light as fn(&mut AppState),
            false,
        ),
    ] {
        let mut state = AppState::default();
        apply_scene(&mut state);
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(dark, 2.0));
        settle(&mut rt);
        assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, scene_name);

        // 3-pane column proportions: 200 pt | 300 pt | >= 660 pt (target 680 pt at 1180 pt).
        let sidebar_r = find_rect(&rt, "workspace/sidebar");
        let list_r = find_rect(&rt, "workspace/list");
        let detail_r = find_rect(&rt, "workspace/detail");
        assert!(
            (198.0..=202.0).contains(&sidebar_r[2]),
            "[{scene_name}] workspace/sidebar width {} not in [198, 202]",
            sidebar_r[2]
        );
        assert!(
            (298.0..=302.0).contains(&list_r[2]),
            "[{scene_name}] workspace/list width {} not in [298, 302]",
            list_r[2]
        );
        assert!(
            detail_r[2] >= 660.0,
            "[{scene_name}] workspace/detail width {} < 660.0",
            detail_r[2]
        );

        // Flush 38 pt drag strips across all 3 columns.
        for strip_key in [
            "sidebar/titlebar-drag",
            "list/titlebar-drag",
            "detail/titlebar-drag",
        ] {
            let r = find_rect(&rt, strip_key);
            assert!(
                (36.0..=40.0).contains(&r[3]),
                "[{scene_name}] {strip_key} height {} not in [36, 40]",
                r[3]
            );
        }

        // Brand mark (20 pt) and detail monogram avatar (44 pt).
        let brand_mark = find_rect(&rt, "sidebar/brand/mark");
        assert!(
            (18.0..=22.0).contains(&brand_mark[2]) && (18.0..=22.0).contains(&brand_mark[3]),
            "[{scene_name}] sidebar/brand/mark size {:?} not ~20x20",
            brand_mark
        );
        let detail_avatar = find_rect(&rt, "detail/avatar");
        assert!(
            (42.0..=46.0).contains(&detail_avatar[2]) && (42.0..=46.0).contains(&detail_avatar[3]),
            "[{scene_name}] detail/avatar size {:?} not ~44x44",
            detail_avatar
        );

        // Owner Rulings #1 & #2: Sidebar groups VAULTS / KINDS / SECURITY + footer gear & lock.
        for key in [
            "sidebar/section/vaults",
            "sidebar/nav/all",
            "sidebar/nav/trash",
            "sidebar/section/kinds",
            "sidebar/nav/logins",
            "sidebar/nav/passkeys",
            "sidebar/nav/sends",
            "sidebar/nav/requests",
            "sidebar/section/security",
            "sidebar/nav/watchtower",
            "sidebar/nav/generator",
            "sidebar/nav/seats",
            "sidebar/nav/audit",
            "sidebar/sync-status",
            "sidebar/settings-btn",
            "sidebar/lock-btn",
            "detail/open-fill-btn",
            "detail/notes",
        ] {
            assert!(
                rt.find(key).is_some(),
                "[{scene_name}] missing required key {key:?}"
            );
        }

        // W8.5 Owner Ruling: Requests sits nested under Sends (indented right & directly below).
        let sends_r = find_rect(&rt, "sidebar/nav/sends");
        let requests_r = find_rect(&rt, "sidebar/nav/requests");
        assert!(
            requests_r[0] > sends_r[0] + 8.0,
            "[{scene_name}] sidebar/nav/requests x={} must be indented under sidebar/nav/sends x={}",
            requests_r[0],
            sends_r[0]
        );
        assert!(
            requests_r[1] >= sends_r[1] + sends_r[3] - 1.0,
            "[{scene_name}] sidebar/nav/requests y={} must sit directly below sidebar/nav/sends bottom={}",
            requests_r[1],
            sends_r[1] + sends_r[3]
        );

        // Import & Export must NOT appear as a top-level sidebar row (moved into Settings).
        assert!(
            rt.find("sidebar/nav/import-export").is_none(),
            "[{scene_name}] Import & Export must live inside Settings, not top-level sidebar"
        );

        // Shared vaults seeded in demo vault must render under VAULTS.
        let shared_vault_rows = rt
            .elements()
            .into_iter()
            .filter(|el| {
                !el.exiting
                    && el
                        .key
                        .as_deref()
                        .is_some_and(|k| k.starts_with("sidebar/nav/shared-vault/"))
            })
            .count();
        assert!(
            shared_vault_rows >= 2,
            "[{scene_name}] expected demo shared vaults in VAULTS sidebar section, found {shared_vault_rows}"
        );
    }
}

#[test]
fn lock_screen_geometry_movable_drag_strip_brand_mark_and_pq_badge() {
    for &(scene_name, apply_scene, dark) in &[
        ("lock-dark", scene_lock_dark as fn(&mut AppState), true),
        ("lock-light", scene_lock_light as fn(&mut AppState), false),
    ] {
        let mut state = AppState::default();
        apply_scene(&mut state);
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(dark, 2.0));
        settle(&mut rt);
        assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, scene_name);

        let drag_r = find_rect(&rt, "lock/titlebar-drag");
        assert!(
            (36.0..=40.0).contains(&drag_r[3]) && drag_r[1] <= 1.0,
            "[{scene_name}] lock/titlebar-drag rect {drag_r:?} must be 38 pt at top edge"
        );

        let mark_r = find_rect(&rt, "lock/brand-mark");
        assert!(
            (54.0..=58.0).contains(&mark_r[2]) && (54.0..=58.0).contains(&mark_r[3]),
            "[{scene_name}] lock/brand-mark rect {mark_r:?} must be 56x56 pt"
        );

        let pw_r = find_rect(&rt, "lock/password");
        assert!(
            (276.0..=284.0).contains(&pw_r[2]) && (38.0..=44.0).contains(&pw_r[3]),
            "[{scene_name}] lock/password rect {pw_r:?} must be ~280x40 pt"
        );

        let pq_r = find_rect(&rt, "lock/pq-badge");
        assert!(
            pq_r[3] <= 28.0,
            "[{scene_name}] lock/pq-badge height {} exceeds 28 pt subtle ceiling",
            pq_r[3]
        );

        let card_r = find_rect(&rt, "lock/card");
        let center_x = card_r[0] + card_r[2] * 0.5;
        assert!(
            (center_x - 590.0).abs() <= 4.0,
            "[{scene_name}] lock/card center_x {center_x} not centered around 590.0"
        );
    }
}

#[test]
fn open_and_fill_opens_https_url_copies_secret_and_avoids_toast_overlap() {
    let mut rt = build_app(AppState::new_unlocked(demo_vault_state("Personal Vault")))
        .headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    settle(&mut rt);

    rt.click("detail/open-fill-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    // Must request opening the primary https:// URL via Rune's URL bridge.
    let opened_urls = rt.take_url_requests();
    assert_eq!(
        opened_urls,
        vec!["https://github.com/login".to_owned()],
        "Open & fill must request opening the login's primary https:// URL"
    );

    // Must arm concealed clipboard countdown AND show workspace status toast.
    assert!(
        rt.state.desktop.clipboard_countdown.is_some(),
        "Open & fill must copy password to concealed auto-clearing clipboard"
    );
    assert!(
        rt.state
            .unlocked()
            .and_then(|u| u.toast_message.as_deref())
            .is_some_and(|m| m.contains("github.com")),
        "Open & fill must emit toast naming the opened host"
    );

    // Both toasts must mount without overlapping each other (Blocker B8).
    let status_r = find_rect(&rt, "workspace/toast");
    let clip_r = find_rect(&rt, "desktop/clipboard-toast-overlay");
    let status_bottom = status_r[1] + status_r[3];
    assert!(
        status_bottom <= clip_r[1] + 1.0,
        "workspace/toast {status_r:?} must sit strictly above desktop/clipboard-toast-overlay {clip_r:?}"
    );
}

#[test]
fn settings_cmd_comma_tabs_theme_switch_and_embedded_import_export() {
    let mut rt = build_app(AppState::new_unlocked(demo_vault_state("Personal Vault")))
        .headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    settle(&mut rt);

    // Default ThemePreference follows OS (Owner Ruling #5).
    assert_eq!(rt.state.theme_preference(), ThemePreference::System);

    // Cmd/Ctrl + , navigates directly to NavSection::Settings (Blocker B7).
    rt.key(KeyEvent {
        key: Key::Text(",".to_owned()),
        mods: Mods::CMD,
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.unlocked().map(|u| &u.nav),
        Some(&NavSection::Settings)
    );
    assert!(!rt.state.desktop.security.settings_modal_open);

    let drag_r = find_rect(&rt, "settings/titlebar-drag");
    assert!((36.0..=40.0).contains(&drag_r[3]));
    assert!(rt.find("settings/tabs").is_some());
    assert!(rt.find("settings/theme-segmented").is_some());
    assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, "settings-appearance");

    // Verify ThemePreference transitions cleanly: Light -> Dark -> System.
    rt.update(|s, tx| s.set_theme_preference(ThemePreference::Light, tx));
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.theme_preference(), ThemePreference::Light);
    assert!(rt.state.theme_override.is_none());

    rt.update(|s, tx| s.set_theme_preference(ThemePreference::Dark, tx));
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.theme_preference(), ThemePreference::Dark);

    rt.update(|s, tx| s.set_theme_preference(ThemePreference::System, tx));
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.theme_preference(), ThemePreference::System);

    // Switch to Security tab.
    rt.update(|s, _| s.set_settings_section(SettingsSection::Security));
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    assert!(rt.find("settings/security-card").is_some());
    assert!(rt.find("desktop/capture-support-badge").is_some());
    assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, "settings-security");

    // Switch to Import & Export tab — must NOT mount duplicate import-export/titlebar-drag (Blocker B3).
    rt.update(|s, _| s.set_settings_section(SettingsSection::ImportExport));
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    assert!(rt.find("settings/titlebar-drag").is_some());
    assert!(
        rt.find("import-export/titlebar-drag").is_none(),
        "Settings -> Import & Export must use embedded_view without duplicate 38 pt drag strip"
    );
    assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, "settings-import-export");

    // Switch to About tab — must mount 56 pt P2 mark and PQ architecture summary (Ruling #4).
    rt.update(|s, _| s.set_settings_section(SettingsSection::About));
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    let about_mark = find_rect(&rt, "settings/about-mark");
    assert!((54.0..=58.0).contains(&about_mark[2]));
    assert!(rt.find("settings/pq-architecture-card").is_some());
    assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, "settings-about");
}

#[test]
fn desktop_generator_scene_and_shortcuts_k_and_g() {
    let mut state = AppState::default();
    scene_workspace_generator(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    settle(&mut rt);
    assert_clean_frame(&mut rt, DEFAULT_WINDOW_SIZE, "workspace-generator");
    assert!(rt.find("generator/mode").is_some());

    // Verify Cmd/Ctrl+G switches to Generator from Vault view and Cmd/Ctrl+K focuses search.
    let mut rt2 = build_app(AppState::new_unlocked(demo_vault_state("Personal Vault")))
        .headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    settle(&mut rt2);

    rt2.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods::CMD,
    });
    rt2.frame(1.0 / 60.0);
    for ch in ["g", "i", "t"] {
        rt2.key(KeyEvent {
            key: Key::Text(ch.to_owned()),
            mods: Mods::NONE,
        });
    }
    rt2.frame(1.0 / 60.0);
    assert_eq!(
        rt2.state.unlocked().map(|u| u.search_edit.text.as_str()),
        Some("git"),
        "Cmd/Ctrl+K must focus workspace/search so typed characters enter search_edit"
    );

    rt2.key(KeyEvent {
        key: Key::Text("g".to_owned()),
        mods: Mods::CMD,
    });
    rt2.frame(1.0 / 60.0);
    assert_eq!(
        rt2.state.unlocked().map(|u| &u.nav),
        Some(&NavSection::Generator)
    );
}

#[test]
fn phone_safe_areas_tabs_and_settings_export_vault_push() {
    for &(scene_name, apply_scene) in &[
        (
            "responsive-phone-list",
            scene_responsive_phone_list as fn(&mut AppState),
        ),
        (
            "responsive-phone-generator",
            scene_responsive_phone_generator as fn(&mut AppState),
        ),
        (
            "responsive-phone-settings",
            scene_responsive_phone_settings as fn(&mut AppState),
        ),
    ] {
        let mut state = AppState::default();
        apply_scene(&mut state);
        let mut rt = build_app(state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 3.0));
        rt.set_safe_area(IPHONE_SAFE_AREA);
        settle(&mut rt);
        assert_clean_frame(&mut rt, PHONE_VIEWPORT_SIZE, scene_name);

        let topbar_r = find_rect(&rt, "responsive/phone-topbar");
        assert!(
            topbar_r[1] >= IPHONE_SAFE_AREA[0] - 0.5,
            "[{scene_name}] phone-topbar y={} must clear 59 pt Dynamic Island safe area",
            topbar_r[1]
        );
        assert!(
            rt.find("workspace/split").is_none(),
            "[{scene_name}] desktop SplitView must not mount on Compact phone"
        );

        for tab in MobileTab::ALL {
            let tab_key = format!("responsive/tab/{}", tab.slug());
            let r = find_rect(&rt, &tab_key);
            assert!(
                r[3] >= MOBILE_TOUCH_TARGET_PT - 0.5,
                "[{scene_name}] {tab_key} height {} < 44 pt",
                r[3]
            );
        }
    }

    // Blocker B5: On Compact phone, Settings -> Import & Export -> Export Vault must mount
    // import_export::inspector_view (NOT empty single-pane sentinel).
    let mut state = AppState::default();
    scene_responsive_phone_settings(&mut state);
    state.settings_section = SettingsSection::ImportExport;
    let mut rt = build_app(state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 3.0));
    rt.set_safe_area(IPHONE_SAFE_AREA);
    settle(&mut rt);
    assert_clean_frame(&mut rt, PHONE_VIEWPORT_SIZE, "phone-settings-import-export");

    rt.click("responsive/open-inspector-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.responsive.mobile_pane, MobilePane::Detail);
    assert!(
        rt.find("import-export/inspector-root").is_some(),
        "Phone Settings -> Import & Export -> Export Vault must mount import-export/inspector-root"
    );
    assert!(
        rt.find("import-export/export-btn").is_some(),
        "Phone Settings -> Import & Export -> Export Vault must expose export controls"
    );
    assert_clean_frame(&mut rt, PHONE_VIEWPORT_SIZE, "phone-settings-export-detail");
}

#[test]
fn tablet_split_and_full_width_generator_and_settings() {
    // 1. Standard tablet 2-pane split (list + detail).
    let mut state = AppState::default();
    scene_responsive_tablet_split(&mut state);
    let mut rt = build_app(state).headless_runtime(TABLET_VIEWPORT_SIZE, Env::new(true, 2.0));
    settle(&mut rt);
    assert_clean_frame(&mut rt, TABLET_VIEWPORT_SIZE, "tablet-split");
    let main_r = find_rect(&rt, "responsive/tablet-main");
    let detail_r = find_rect(&rt, "responsive/tablet-detail");
    assert!(main_r[0] + main_r[2] <= detail_r[0] + 2.0);

    // 2. Blocker B6: Generator on Medium tablet renders full-width (no empty right pane).
    let mut gen_state = AppState::default();
    scene_workspace_generator(&mut gen_state);
    let mut gen_rt =
        build_app(gen_state).headless_runtime(TABLET_VIEWPORT_SIZE, Env::new(true, 2.0));
    settle(&mut gen_rt);
    assert_clean_frame(&mut gen_rt, TABLET_VIEWPORT_SIZE, "tablet-generator");
    let gen_main_r = find_rect(&gen_rt, "responsive/tablet-main");
    assert!(
        gen_main_r[2] >= TABLET_VIEWPORT_SIZE.0 - 4.0,
        "Tablet Generator main pane width {} must be full-width (~{})",
        gen_main_r[2],
        TABLET_VIEWPORT_SIZE.0
    );
    assert!(gen_rt.find("responsive/tablet-detail").is_none());

    // 3. Blocker B6: Settings (Appearance) on Medium tablet renders full-width.
    let mut set_state = AppState::default();
    scene_workspace_settings(&mut set_state);
    let mut set_rt =
        build_app(set_state).headless_runtime(TABLET_VIEWPORT_SIZE, Env::new(true, 2.0));
    settle(&mut set_rt);
    assert_clean_frame(&mut set_rt, TABLET_VIEWPORT_SIZE, "tablet-settings");
    let set_main_r = find_rect(&set_rt, "responsive/tablet-main");
    assert!(
        set_main_r[2] >= TABLET_VIEWPORT_SIZE.0 - 4.0,
        "Tablet Settings main pane width {} must be full-width (~{})",
        set_main_r[2],
        TABLET_VIEWPORT_SIZE.0
    );
    assert!(set_rt.find("responsive/tablet-detail").is_none());
}
