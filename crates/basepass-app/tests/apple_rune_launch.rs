// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Apple Rune app launch integration test suite for macOS and iOS Simulator viewport profiles
//! (BP-42 / Seam W6-S4).
//!
//! Verifies:
//! 1. Headless `Runtime<AppState>` launch at macOS desktop (`1180x740`, scale `2.0`) and iOS
//!    Simulator iPhone (`390x844` with iPhone hardware safe area `[59.0, 0.0, 34.0, 0.0]`, scale
//!    `3.0`) settles cleanly in `< 20` frames with 0 overflows, 0 duplicate sibling key warnings,
//!    `!rt.animating()`, and `poll() == false` at rest.
//! 2. `state::SCENES` registers all Wave 4 responsive scenes and Wave 6 compact phone scenes.
//! 3. On macOS with `--features tooling`, spawns the compiled `basepass-app` binary directly with
//!    `--list-scenes`, `--scene workspace-dark --size 1180x740 --tree <path>`, and
//!    `--scene responsive-phone-list --size 390x844 --tree <path>`, asserting exit code `0`,
//!    zero panics, zero Rune key warnings, and non-empty JSON accessibility/layout tree output.

#![forbid(unsafe_code)]

use basepass_app::responsive_state::{PHONE_VIEWPORT_SIZE, scene_responsive_phone_list};
use basepass_app::state::{SCENES, ThemeOverride, scene_lock_dark, scene_workspace_dark};
use basepass_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use rune::{Env, Runtime};

/// Maximum number of frames allowed for a cold Rune launch to reach a completely idle rest state.
const MAX_LAUNCH_SETTLE_FRAMES: usize = 20;

/// iPhone Dynamic Island / Home Indicator safe-area insets in Rune's `[top, right, bottom, left]` order.
const IPHONE_SAFE_AREA_INSETS: [f32; 4] = [59.0, 0.0, 34.0, 0.0];

fn assert_clean_frame_at_rest(rt: &mut Runtime<AppState>, window_size: (f32, f32), label: &str) {
    let warnings = rt.key_warnings().unwrap_or(&[]);
    assert!(
        warnings.is_empty(),
        "[{label}] unexpected Rune key warnings: {warnings:?}"
    );

    let elements = rt.elements();
    assert!(
        !elements.is_empty(),
        "[{label}] expected non-empty mounted element tree"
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
        "[{label}] runtime must not animate continuously at rest; reasons={:?}",
        rt.animating_reasons()
    );

    let mut poll_changed = true;
    rt.update(|s, tx| {
        let now = s.clock;
        poll_changed = s.poll(now, tx);
    });
    assert!(
        !poll_changed,
        "[{label}] AppState::poll() must return false at rest"
    );
}

fn step_until_idle(rt: &mut Runtime<AppState>, label: &str) -> usize {
    rt.frame(0.0);
    rt.settle_all();
    let mut frames = 1usize;
    while rt.animating() && frames < MAX_LAUNCH_SETTLE_FRAMES {
        rt.frame(1.0 / 60.0);
        frames += 1;
    }
    assert!(
        frames < MAX_LAUNCH_SETTLE_FRAMES && !rt.animating(),
        "[{label}] failed to settle within < {MAX_LAUNCH_SETTLE_FRAMES} frames (frames={frames}, reasons={:?})",
        rt.animating_reasons()
    );
    frames
}

#[test]
fn headless_macos_desktop_launch_settles_cleanly_under_20_frames() {
    for &(dark, mode_tag) in &[(true, "dark"), (false, "light")] {
        let mut state = AppState::default();
        scene_workspace_dark(&mut state);
        state.set_theme_override(Some(ThemeOverride {
            dark,
            increased_contrast: false,
        }));

        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(dark, 2.0));
        rt.set_system_dark(dark);

        let frames = step_until_idle(&mut rt, &format!("macos-desktop-{mode_tag}"));
        assert!(frames < MAX_LAUNCH_SETTLE_FRAMES);
        assert!(
            rt.find("workspace/split").is_some(),
            "macOS desktop launch must mount 3-pane workspace/split"
        );
        assert_clean_frame_at_rest(
            &mut rt,
            DEFAULT_WINDOW_SIZE,
            &format!("macos-desktop-{mode_tag}"),
        );
    }
}

#[test]
fn headless_ios_simulator_iphone_launch_settles_cleanly_with_safe_area() {
    for &(dark, mode_tag) in &[(true, "dark"), (false, "light")] {
        let mut state = AppState::default();
        scene_responsive_phone_list(&mut state);
        state.set_theme_override(Some(ThemeOverride {
            dark,
            increased_contrast: false,
        }));

        let mut rt = build_app(state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(dark, 3.0));
        rt.set_system_dark(dark);
        rt.set_safe_area(IPHONE_SAFE_AREA_INSETS);

        let frames = step_until_idle(&mut rt, &format!("ios-sim-phone-list-{mode_tag}"));
        assert!(frames < MAX_LAUNCH_SETTLE_FRAMES);
        assert!(
            rt.find("responsive/phone-topbar").is_some(),
            "iOS Simulator phone launch must mount responsive/phone-topbar"
        );
        assert!(
            rt.find("responsive/bottom-tabs").is_some(),
            "iOS Simulator phone launch must mount responsive/bottom-tabs"
        );
        assert!(
            rt.find("workspace/split").is_none(),
            "desktop 3-pane SplitView must not mount on 390x844 iPhone viewport"
        );
        assert_clean_frame_at_rest(
            &mut rt,
            PHONE_VIEWPORT_SIZE,
            &format!("ios-sim-phone-list-{mode_tag}"),
        );
    }

    // Also verify cold locked launch on iPhone viewport with safe-area insets.
    let mut locked = AppState::default();
    scene_lock_dark(&mut locked);
    let mut locked_rt =
        build_app(locked).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 3.0));
    locked_rt.set_system_dark(true);
    locked_rt.set_safe_area(IPHONE_SAFE_AREA_INSETS);

    let frames = step_until_idle(&mut locked_rt, "ios-sim-lock-dark");
    assert!(frames < MAX_LAUNCH_SETTLE_FRAMES);
    assert!(locked_rt.find("lock/card").is_some());
    assert_clean_frame_at_rest(&mut locked_rt, PHONE_VIEWPORT_SIZE, "ios-sim-lock-dark");
}

#[test]
fn scenes_registry_exposes_wave4_and_wave6_apple_launch_scenes() {
    let scene_names: Vec<&str> = SCENES.iter().map(|&(name, _)| name).collect();
    for required in [
        "lock-dark",
        "workspace-dark",
        "responsive-phone-list",
        "responsive-phone-detail",
        "responsive-phone-drawer",
        "responsive-tablet-split",
        "responsive-phone-watchtower",
        "responsive-phone-import-export",
        "responsive-phone-audit",
        "responsive-phone-passkeys",
    ] {
        assert!(
            scene_names.contains(&required),
            "missing required scene '{required}' in SCENES: {scene_names:?}"
        );
    }
}

/// Live macOS `basepass-app` subprocess launch tests.
///
/// Requires `--features tooling` so Rune parses `--list-scenes`, `--scene`, `--size`, and
/// `--tree` headlessly rather than opening a live GUI window during `cargo test --workspace`.
/// Invoked directly by `platforms/apple/Scripts/test-rune-launch.sh --macos`.
#[cfg(all(target_os = "macos", feature = "tooling"))]
mod macos_binary_launch {
    use std::fs;
    use std::process::Command;

    const BASEPASS_APP_BIN: &str = env!("CARGO_BIN_EXE_basepass-app");

    fn assert_no_rune_warnings_or_panics(stderr: &str, label: &str) {
        assert!(
            !stderr.contains("panicked at"),
            "[{label}] basepass-app panicked:\n{stderr}"
        );
        assert!(
            !stderr.contains("duplicate sibling key"),
            "[{label}] basepass-app emitted duplicate sibling key warning:\n{stderr}"
        );
    }

    #[test]
    fn macos_binary_list_scenes_includes_wave4_and_wave6_compact_scenes() {
        let output = Command::new(BASEPASS_APP_BIN)
            .arg("--list-scenes")
            .env("RUNE_STRICT_KEYS", "1")
            .output()
            .expect("spawn basepass-app --list-scenes");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "basepass-app --list-scenes failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
        assert_no_rune_warnings_or_panics(&stderr, "list-scenes");

        for scene in [
            "workspace-dark",
            "responsive-phone-list",
            "responsive-phone-detail",
            "responsive-phone-drawer",
            "responsive-tablet-split",
            "responsive-phone-watchtower",
            "responsive-phone-import-export",
            "responsive-phone-audit",
            "responsive-phone-passkeys",
        ] {
            assert!(
                stdout
                    .lines()
                    .any(|line| line.trim() == scene || line.contains(scene)),
                "expected scene '{scene}' in --list-scenes output:\n{stdout}"
            );
        }
    }

    #[test]
    fn macos_binary_launches_workspace_dark_and_responsive_phone_list_trees() {
        let tmp = tempfile::tempdir().expect("create temp dir for tree dumps");

        for (scene, size) in [
            ("workspace-dark", "1180x740"),
            ("responsive-phone-list", "390x844"),
        ] {
            let tree_path = tmp.path().join(format!("{scene}-tree.json"));
            let output = Command::new(BASEPASS_APP_BIN)
                .args([
                    "--scene",
                    scene,
                    "--size",
                    size,
                    "--tree",
                    tree_path.to_str().expect("UTF-8 temp path"),
                ])
                .env("RUNE_STRICT_KEYS", "1")
                .output()
                .expect("spawn basepass-app headless scene");

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "basepass-app --scene {scene} --size {size} failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status
            );
            assert_no_rune_warnings_or_panics(&stderr, scene);

            let tree_raw = fs::read_to_string(&tree_path)
                .unwrap_or_else(|err| panic!("missing tree output for {scene}: {err}"));
            assert!(
                !tree_raw.trim().is_empty(),
                "[{scene}] --tree output must be non-empty"
            );
            let parsed: serde_json::Value = serde_json::from_str(&tree_raw)
                .unwrap_or_else(|err| panic!("[{scene}] --tree output is not valid JSON: {err}"));
            assert!(
                parsed.is_object(),
                "[{scene}] --tree root must be a JSON object"
            );
        }
    }
}
