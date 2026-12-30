// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune verification suite for `basepass-app` responsive mobile and tablet layouts
//! (T23 / Seam W4-S6):
//! - All 4 Contract §9.2 named scenes (`responsive-phone-list`, `responsive-phone-detail`,
//!   `responsive-phone-drawer`, `responsive-tablet-split`) at their target `--size` viewports
//!   (`390x844`, `820x1180`) AND at `DEFAULT_WINDOW_SIZE` (`1180x740`) across Dark, Light,
//!   and Increased Contrast modes
//! - Minimum 44 pt touch targets (`MOBILE_TOUCH_TARGET_PT`) and hardware safe-area inset
//!   compliance (`Runtime::set_safe_area`)
//! - Compact phone single-pane push stack (`List` <-> `Detail`), bottom tab navigation,
//!   slide-over navigation `Drawer`, bottom Item Actions `Sheet`, and Escape dismissal
//! - `SwipeRow` quick actions (Copy concealed secret, Favorite toggle, Trash toggle)
//! - Medium tablet 2-pane split (main + detail inspector) at `820x1180` and `640x960`
//! - Phone-adapted lock screen width (`adapt_lock_screen_width`) and lock zeroization / state reset
//! - 10,000-row virtualized phone list bounded mounts & 0% idle CPU at rest

#![forbid(unsafe_code)]

use basepass_app::responsive_state::{
    COMPACT_MAX_WIDTH, LayoutClass, MEDIUM_MAX_WIDTH, MOBILE_TOUCH_TARGET_PT, MobilePane,
    MobileTab, PHONE_VIEWPORT_SIZE, RESPONSIVE_SCENES, TABLET_VIEWPORT_SIZE,
    adapt_lock_screen_width, effective_layout_class, layout_class,
};
use basepass_app::state::{ThemeOverride, demo_vault_state, large_vault_state};
use basepass_app::{AppState, DEFAULT_WINDOW_SIZE, NavSection, build_app};
use rune::{Env, Key, KeyEvent, Mods, PaintCommand, Runtime, SnapshotFrame};
use rune_kit_core::swipe_row::swipe_action_key;
use rune_kit_core::{SwipeEvent, SwipeSide, drawer_key};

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

fn assert_clean_frame(rt: &Runtime<AppState>, window_size: (f32, f32), label: &str) {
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
}

fn find_rect_by_key(rt: &Runtime<AppState>, target_key: &str) -> Option<[f32; 4]> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(target_key))
        .map(|el| el.rect)
}

#[test]
fn all_responsive_scenes_render_cleanly_at_target_and_desktop_sizes() {
    let names: Vec<&str> = RESPONSIVE_SCENES.iter().map(|&(name, _)| name).collect();
    assert_eq!(
        names,
        vec![
            "responsive-phone-list",
            "responsive-phone-detail",
            "responsive-phone-drawer",
            "responsive-tablet-split",
        ]
    );

    for &(scene_name, apply_scene) in RESPONSIVE_SCENES {
        let target_size = if scene_name.contains("tablet") {
            TABLET_VIEWPORT_SIZE
        } else {
            PHONE_VIEWPORT_SIZE
        };

        for &(size, size_tag) in &[(target_size, "target"), (DEFAULT_WINDOW_SIZE, "desktop")] {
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

                let mut rt = build_app(state).headless_runtime(size, Env::new(dark, 2.0));
                rt.set_system_dark(dark);
                rt.set_system_increased_contrast(ic);
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(1.0 / 60.0);

                let label = format!("{scene_name}-{size_tag}-{mode_tag}");
                assert_clean_frame(&rt, size, &label);
                assert!(
                    !rt.animating(),
                    "[{label}] responsive scene must not animate continuously at rest"
                );
            }
        }
    }
}

#[test]
fn phone_stack_navigation_touch_targets_and_safe_area_insets() {
    let size = PHONE_VIEWPORT_SIZE;
    let safe_insets = [59.0, 0.0, 34.0, 0.0];
    let mut state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.set_safe_area(safe_insets);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_clean_frame(&rt, size, "phone-list-safe-area");

    // Desktop 3-pane split must NOT be mounted at 390 pt phone width.
    assert!(
        rt.find("workspace/split").is_none(),
        "desktop SplitView must not mount on Compact phone viewports"
    );
    assert!(rt.find("responsive/phone-topbar").is_some());
    assert!(rt.find("responsive/bottom-tabs").is_some());

    // Every primary phone touch control must meet >= 44 pt minimum touch target and respect safe area.
    for key in [
        "responsive/nav-drawer-btn",
        "responsive/search-toggle-btn",
        "responsive/lock-btn",
    ] {
        let rect = find_rect_by_key(&rt, key)
            .unwrap_or_else(|| panic!("missing phone topbar control {key:?}"));
        assert!(
            rect[2] >= MOBILE_TOUCH_TARGET_PT - 0.5 && rect[3] >= MOBILE_TOUCH_TARGET_PT - 0.5,
            "control {key:?} size ({}, {}) is below 44 pt touch target minimum",
            rect[2],
            rect[3]
        );
        assert!(
            rect[1] >= safe_insets[0] - 0.5,
            "control {key:?} y={} intrudes into top safe area {}",
            rect[1],
            safe_insets[0]
        );
    }

    for tab in MobileTab::ALL {
        let key = format!("responsive/tab/{}", tab.slug());
        let rect =
            find_rect_by_key(&rt, &key).unwrap_or_else(|| panic!("missing bottom tab {key:?}"));
        assert!(
            rect[2] >= MOBILE_TOUCH_TARGET_PT - 0.5 && rect[3] >= MOBILE_TOUCH_TARGET_PT - 0.5,
            "tab {key:?} size ({}, {}) is below 44 pt touch target minimum",
            rect[2],
            rect[3]
        );
        assert!(
            rect[1] + rect[3] <= size.1 - safe_insets[2] + 0.5,
            "tab {key:?} bottom {} intrudes into bottom safe area {}",
            rect[1] + rect[3],
            safe_insets[2]
        );
    }

    // Tap first vault item -> pushes stack to MobilePane::Detail.
    let first_row_key = rt
        .state
        .unlocked()
        .and_then(|u| u.items.first())
        .map(|e| e.row_key.clone())
        .expect("demo vault has items");
    rt.click(&first_row_key);
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    assert_eq!(rt.state.responsive.mobile_pane, MobilePane::Detail);
    assert!(rt.find("responsive/detail-header").is_some());
    assert!(rt.find("responsive/back-btn").is_some());
    assert!(rt.find("detail/field/password").is_some());
    assert!(rt.find("detail/totp").is_some());
    assert_clean_frame(&rt, size, "phone-detail-concealed");

    // Password stays concealed until explicitly revealed.
    let concealed_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        painted_texts(&concealed_snap)
            .iter()
            .all(|t| !t.contains("Faience-9482!Obsidian#77")),
        "plaintext password must remain concealed by default on phone detail"
    );

    // Reveal password and verify syntax-colored plaintext renders without overflow.
    rt.update(|s, _tx| s.toggle_reveal_field("password"));
    let revealed_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        painted_texts(&revealed_snap)
            .join("")
            .contains("Faience-9482"),
        "revealed password should render in compact phone secret well"
    );
    assert_clean_frame(&rt, size, "phone-detail-revealed");

    // Open Item Actions Sheet -> mounts cleanly, Escape dismisses it.
    rt.click("responsive/actions-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(rt.state.responsive.actions_sheet.is_open());
    assert!(rt.find("responsive/sheet-copy-btn").is_some());
    assert_clean_frame(&rt, size, "phone-actions-sheet");

    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(
        !rt.state.responsive.actions_sheet.is_open(),
        "Escape must dismiss open Item Actions Sheet"
    );

    // Tap Back -> pops stack back to MobilePane::List.
    rt.click("responsive/back-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.responsive.mobile_pane, MobilePane::List);
    assert!(rt.find("responsive/bottom-tabs").is_some());
    assert_clean_frame(&rt, size, "phone-back-to-list");

    // Tap Watchtower bottom tab -> switches active nav to NavSection::Watchtower cleanly,
    // then switch back to Vault and verify clean frame rendering.
    rt.click("responsive/tab/watchtower");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.unlocked().map(|u| u.nav),
        Some(NavSection::Watchtower)
    );
    assert_eq!(rt.state.responsive.mobile_tab, MobileTab::Watchtower);
    assert!(
        rt.key_warnings().unwrap_or(&[]).is_empty(),
        "switching to Watchtower tab must emit zero Rune key warnings"
    );

    rt.click("responsive/tab/vault");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.unlocked().map(|u| u.nav), Some(NavSection::All));
    assert_eq!(rt.state.responsive.mobile_tab, MobileTab::Vault);
    assert_clean_frame(&rt, size, "phone-tab-vault-return");
}

#[test]
fn phone_navigation_drawer_open_close_and_escape_dismissal() {
    let size = PHONE_VIEWPORT_SIZE;
    let state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();

    assert!(!rt.state.responsive.nav_drawer.is_open());
    rt.click("responsive/nav-drawer-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    assert!(rt.state.responsive.nav_drawer.is_open());
    let panel_key = drawer_key("responsive/nav-drawer");
    assert!(
        rt.find(&panel_key).is_some(),
        "expected open drawer panel {panel_key:?}"
    );
    assert!(
        rt.find("sidebar/nav/all").is_some(),
        "expected sidebar navigation mounted inside open drawer"
    );
    assert_clean_frame(&rt, size, "phone-drawer-open");

    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(
        !rt.state.responsive.nav_drawer.is_open(),
        "Escape must dismiss open navigation Drawer"
    );
    assert_clean_frame(&rt, size, "phone-drawer-closed");
}

#[test]
fn phone_swipe_row_actions_copy_favorite_and_trash() {
    let size = PHONE_VIEWPORT_SIZE;
    let state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();

    let (item_id, row_key, initial_fav) = {
        let u = rt.state.unlocked().expect("unlocked");
        let entry = u.items.first().expect("demo item");
        (
            entry.metadata.id,
            entry.row_key.clone(),
            entry.metadata.favorite,
        )
    };

    // Reveal leading SwipeRow tray ("copy") and activate it -> starts concealed clipboard copy.
    rt.update(|s, _tx| {
        drop(s.responsive.swipe_state.step(SwipeEvent::Open {
            id: item_id,
            side: SwipeSide::Leading,
            width: 76.0,
        }));
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_clean_frame(&rt, size, "phone-swipe-leading-open");

    let copy_key = swipe_action_key(&row_key, "copy");
    assert!(
        rt.find(&copy_key).is_some(),
        "expected leading SwipeAction button {copy_key:?}"
    );
    rt.click(&copy_key);
    let snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        rt.state.desktop.clipboard_countdown.is_some(),
        "SwipeRow Copy action must copy via concealed clipboard countdown"
    );
    assert!(
        painted_texts(&snap)
            .iter()
            .all(|t| !t.contains("Faience-9482!Obsidian#77")),
        "raw secret must never appear in painted text after SwipeRow copy"
    );

    // Reveal trailing SwipeRow tray ("favorite" + "trash") and toggle Favorite.
    rt.update(|s, _tx| {
        drop(s.responsive.swipe_state.step(SwipeEvent::Open {
            id: item_id,
            side: SwipeSide::Trailing,
            width: 152.0,
        }));
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert_clean_frame(&rt, size, "phone-swipe-trailing-open");

    let fav_key = swipe_action_key(&row_key, "favorite");
    assert!(rt.find(&fav_key).is_some());
    rt.click(&fav_key);
    rt.frame(1.0 / 60.0);
    let updated_fav = rt
        .state
        .unlocked()
        .and_then(|u| u.items.iter().find(|e| e.metadata.id == item_id))
        .map(|e| e.metadata.favorite);
    assert_eq!(updated_fav, Some(!initial_fav));

    // Re-open trailing tray and activate Trash -> item moves out of All into Trash.
    rt.update(|s, _tx| {
        drop(s.responsive.swipe_state.step(SwipeEvent::Open {
            id: item_id,
            side: SwipeSide::Trailing,
            width: 152.0,
        }));
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    let trash_key = swipe_action_key(&row_key, "trash");
    assert!(rt.find(&trash_key).is_some());
    rt.click(&trash_key);
    rt.frame(1.0 / 60.0);
    let is_deleted = rt
        .state
        .unlocked()
        .and_then(|u| u.items.iter().find(|e| e.metadata.id == item_id))
        .is_some_and(|e| e.metadata.is_deleted());
    assert!(is_deleted, "SwipeRow Trash action must soft-delete item");
}

#[test]
fn tablet_medium_split_and_drawer_behavior() {
    for &(size, label) in &[
        (TABLET_VIEWPORT_SIZE, "tablet-820x1180"),
        ((COMPACT_MAX_WIDTH, 960.0), "tablet-640x960-floor"),
    ] {
        let state = AppState::new_unlocked(demo_vault_state("Personal Vault"));
        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);

        assert!(
            rt.find("workspace/split").is_none(),
            "[{label}] desktop 3-pane SplitView must not mount in Medium tablet tier"
        );
        for key in [
            "responsive/tablet-topbar",
            "responsive/tablet-split",
            "responsive/tablet-main",
            "responsive/tablet-detail",
            "responsive/nav-drawer-btn",
            "detail/field/password",
        ] {
            assert!(
                rt.find(key).is_some(),
                "[{label}] missing tablet key {key:?}"
            );
        }
        assert_clean_frame(&rt, size, label);

        // Open slide-over navigation Drawer over the 2-pane split, then dismiss with Escape.
        rt.click("responsive/nav-drawer-btn");
        rt.frame(1.0 / 60.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
        assert!(rt.state.responsive.nav_drawer.is_open());
        assert!(rt.find(&drawer_key("responsive/nav-drawer")).is_some());
        assert_clean_frame(&rt, size, &format!("{label}-drawer"));

        rt.key(KeyEvent {
            key: Key::Escape,
            mods: Mods::NONE,
        });
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.responsive.nav_drawer.is_open());
    }
}

#[test]
fn lock_screen_adapts_width_on_phone_and_lock_resets_responsive_state() {
    assert_eq!(layout_class(PHONE_VIEWPORT_SIZE.0), LayoutClass::Compact);
    assert_eq!(layout_class(TABLET_VIEWPORT_SIZE.0), LayoutClass::Medium);
    assert_eq!(layout_class(MEDIUM_MAX_WIDTH), LayoutClass::Expanded);
    assert_eq!(
        effective_layout_class(DEFAULT_WINDOW_SIZE.0, Some(LayoutClass::Compact)),
        LayoutClass::Compact
    );
    assert!(adapt_lock_screen_width(PHONE_VIEWPORT_SIZE.0, [59.0, 0.0, 34.0, 0.0]) <= 342.0);
    assert_eq!(
        adapt_lock_screen_width(DEFAULT_WINDOW_SIZE.0, [0.0; 4]),
        420.0
    );

    // Locked screen renders cleanly on phone (390x844) with safe-area insets and 0 overflows.
    let mut locked_rt =
        build_app(AppState::default()).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 2.0));
    locked_rt.set_safe_area([59.0, 0.0, 34.0, 0.0]);
    locked_rt.frame(0.0);
    locked_rt.settle_all();
    locked_rt.frame(1.0 / 60.0);
    assert!(locked_rt.find("lock/card").is_some());
    assert_clean_frame(&locked_rt, PHONE_VIEWPORT_SIZE, "phone-lock-screen");

    // Locking from phone Detail + open Actions Sheet drops ZeroizingVaultState and resets overlays.
    let demo = demo_vault_state("Personal Vault");
    let drop_probe = demo.drop_probe();
    let mut unlocked_state = AppState::new_unlocked(demo);
    unlocked_state.responsive.open_detail();
    unlocked_state.responsive.open_actions_sheet();

    let mut rt =
        build_app(unlocked_state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();

    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods::CMD,
    });
    let snap = rt.frame_snapshot(1.0 / 60.0);

    assert!(rt.state.session.is_locked());
    assert!(
        drop_probe.upgrade().is_none(),
        "ZeroizingVaultState must drop immediately on phone lock"
    );
    assert_eq!(rt.state.responsive.mobile_pane, MobilePane::List);
    assert!(!rt.state.responsive.actions_sheet.is_open());
    assert!(!rt.state.responsive.nav_drawer.is_open());
    assert!(
        painted_texts(&snap)
            .iter()
            .all(|t| !t.contains("Faience-9482!Obsidian#77")),
        "secret text must never remain painted after lock"
    );
    assert_clean_frame(&rt, PHONE_VIEWPORT_SIZE, "phone-post-lock");
}

#[test]
fn responsive_phone_10k_vault_bounds_mounted_rows_and_idles_at_zero_cpu() {
    let size = PHONE_VIEWPORT_SIZE;
    let state = AppState::new_unlocked(large_vault_state(10_000));
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    // Allow Rune's incremental virtual-list overscan fill (bounded to <= 8 frames) to finish
    // before asserting 0% idle CPU at rest.
    for _ in 0..8 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }

    let mounted_rows: usize = rt
        .elements()
        .into_iter()
        .filter(|e| {
            e.key.as_deref().is_some_and(|k| {
                k.starts_with("list/item/")
                    && !k.contains("-content")
                    && !k.contains("-action-")
                    && !k.contains("-tray")
            })
        })
        .count();
    assert!(mounted_rows > 0, "expected visible virtualized phone rows");
    assert!(
        mounted_rows <= 64,
        "phone virtual_rows mounted {mounted_rows} rows for 10k vault (expected <= 64)"
    );
    assert_clean_frame(&rt, size, "phone-10k-list");

    let mut poll_changed = true;
    rt.update(|s, tx| {
        poll_changed = s.poll(100.0, tx);
    });
    assert!(!poll_changed, "poll() must return false at rest on phone");
    assert!(
        !rt.animating(),
        "phone runtime must not animate at rest; reasons={:?}",
        rt.animating_reasons()
    );
}
