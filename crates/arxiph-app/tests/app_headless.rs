// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune verification suite for `arxiph-app` (BP-26 + BP-48).
//!
//! Exercises `App::headless_runtime` with `strict_keys(true)` across Light, Dark, and Increased
//! Contrast modes, all named `SCENES`, lock-screen zeroization & secret-view blanking, 10,000-row
//! `El::virtual_rows` virtualization, Resend-style Secret Wells, and BP-48 Agent Seats cloud
//! disclosure & Audit Trail integration.

#![forbid(unsafe_code)]

use arxiph_agent::{CLOUD_MODEL_DISCLOSURE_PREFIX, SeatAccessMode, USE_ONLY_CALM_NOTE};
use arxiph_app::state::{
    SCENES, SeatExecutionPreset, ThemeOverride, demo_vault_state, large_vault_state,
};
use arxiph_app::views::detail::build_password_spans;
use arxiph_app::{
    AppState, DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
    DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
    DEFAULT_PRIVATEBASE_REGION, DEFAULT_WINDOW_SIZE, NavSection, PrivateBaseClientConfig,
    build_app, build_app_spec, handle_power_event,
};
use arxiph_theme::{ArxiphExt, KitEnv, fonts, kit_for_env};
use rune::{Env, Key, KeyEvent, Mods, PaintCommand, PowerEvent, Runtime, SnapshotFrame};

/// Collect all visible painted text strings from a semantic `SnapshotFrame`.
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

/// Assert zero Rune duplicate-key warnings and zero severe window-edge overflow on non-scrolled,
/// non-virtual elements.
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

    // Every visible, non-exiting element's clipped visible intersection must lie within the
    // logical window bounds (within 1.5 pt subpixel tolerance).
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

#[test]
fn all_scenes_render_cleanly_in_light_dark_and_increased_contrast() {
    let size = DEFAULT_WINDOW_SIZE;

    for &(scene_name, apply_scene) in SCENES {
        let mut state = AppState::default();
        apply_scene(&mut state);
        let dark = state.theme_override.is_none_or(|ov| ov.dark);
        let ic = state.theme_override.is_some_and(|ov| ov.increased_contrast);

        let mut rt = build_app(state).headless_runtime(size, Env::new(dark, 2.0));
        rt.set_system_dark(dark);
        rt.set_system_increased_contrast(ic);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
        assert_clean_frame(&rt, size, scene_name);
    }

    // Exercise dynamic OS polarity + Increased Contrast transitions on both locked and unlocked.
    for unlocked in [false, true] {
        let state = if unlocked {
            AppState::new_unlocked(demo_vault_state("Personal"))
        } else {
            AppState::default()
        };
        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        for &(dark, ic, tag) in &[
            (true, false, "dark"),
            (false, false, "light"),
            (true, true, "dark-contrast"),
            (false, true, "light-contrast"),
        ] {
            rt.set_system_dark(dark);
            rt.set_system_increased_contrast(ic);
            rt.frame(1.0 / 60.0);
            rt.settle_all();
            rt.frame(1.0 / 60.0);
            let mode_label = format!("{}-{tag}", if unlocked { "workspace" } else { "lock" });
            assert_clean_frame(&rt, size, &mode_label);
        }
    }
}

#[test]
fn lock_screen_has_contract_keys_and_rejected_shake_settles() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut rt = build_app(AppState::default()).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    for required_key in [
        "lock/root",
        "lock/password",
        "lock/unlock-btn",
        "lock/biometric-btn",
        "lock/passkey-btn",
        "lock/recovery-btn",
    ] {
        assert!(
            rt.find(required_key).is_some(),
            "missing required lock-screen key {required_key:?}"
        );
    }

    // Submit empty / invalid password -> triggers damped rejected shake.
    rt.click("lock/unlock-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .locked()
            .and_then(|l| l.reject_shake_until)
            .is_some(),
        "expected reject_shake_until to arm on rejected unlock attempt"
    );
    assert!(rt.state.session.is_locked());

    // Advance past auth_reject_secs (0.28 s) and verify shake clears and poll idles at false.
    rt.frame(0.35);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .locked()
            .and_then(|l| l.reject_shake_until)
            .is_none(),
        "expected reject_shake_until to clear after shake completes"
    );

    let mut idle_changed = true;
    rt.update(|s, tx| {
        idle_changed = s.poll(10.0, tx);
    });
    assert!(
        !idle_changed,
        "poll() must return false at rest on lock screen"
    );

    // Open and close Recovery Kit dialog via the contract button key.
    rt.click("lock/recovery-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.locked().is_some_and(|l| l.recovery_modal.open),
        "Recovery Kit dialog should open on lock/recovery-btn press"
    );
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.locked().is_some_and(|l| !l.recovery_modal.open),
        "Escape must close Recovery Kit dialog"
    );
}

#[test]
fn locking_drops_and_zeroizes_vault_state_and_blanks_secret_views() {
    let size = DEFAULT_WINDOW_SIZE;
    let demo = demo_vault_state("Personal");
    let drop_probe = demo.drop_probe();
    assert!(
        drop_probe.upgrade().is_some(),
        "drop probe must be live while unlocked"
    );

    let mut rt =
        build_app(AppState::new_unlocked(demo)).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();

    // Demo login password must NOT appear in painted text while concealed.
    let demo_secret = "Faience-9482!Obsidian#77";
    let concealed_snap = rt.frame_snapshot(1.0 / 60.0);
    let concealed_texts = painted_texts(&concealed_snap);
    assert!(
        concealed_texts.iter().all(|t| !t.contains(demo_secret)),
        "plaintext password leaked while concealed!"
    );

    // Reveal the password secret well and confirm syntax-colored plaintext is now shown.
    rt.update(|s, _tx| {
        s.toggle_reveal_field("password");
    });
    let revealed_snap = rt.frame_snapshot(1.0 / 60.0);
    let revealed_joined = painted_texts(&revealed_snap).join("");
    assert!(
        revealed_joined.contains("Faience-9482"),
        "expected revealed password text in snapshot, got: {revealed_joined:?}"
    );

    // Trigger Cmd/Ctrl+L capture-phase shortcut to lock immediately.
    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods::CMD,
    });
    let locked_snap = rt.frame_snapshot(1.0 / 60.0);

    assert!(rt.state.session.is_locked(), "Cmd/Ctrl+L must lock vault");
    assert!(
        drop_probe.upgrade().is_none(),
        "ZeroizingVaultState must be immediately dropped and zeroized on lock"
    );
    let post_lock_texts = painted_texts(&locked_snap);
    for forbidden in [demo_secret, "sk_live_7821", "OPENSSH PRIVATE KEY"] {
        assert!(
            post_lock_texts.iter().all(|t| !t.contains(forbidden)),
            "secret fragment {forbidden:?} remained painted after lock!"
        );
    }

    // Verify PowerEvent::ScreenLocked and PowerEvent::WillSleep also lock & drop immediately.
    for ev in [PowerEvent::ScreenLocked, PowerEvent::WillSleep] {
        let fresh = demo_vault_state("Personal");
        let probe = fresh.drop_probe();
        let mut power_rt =
            build_app(AppState::new_unlocked(fresh)).headless_runtime(size, Env::new(true, 2.0));
        power_rt.frame(0.0);
        power_rt.update(|s, tx| handle_power_event(s, ev, tx));
        power_rt.frame(1.0 / 60.0);
        assert!(
            power_rt.state.session.is_locked(),
            "PowerEvent::{ev:?} must immediately lock vault"
        );
        assert!(
            probe.upgrade().is_none(),
            "PowerEvent::{ev:?} must immediately drop ZeroizingVaultState"
        );
    }
}

#[test]
fn virtualized_10k_vault_bounds_mounted_rows_and_idles_at_zero_cpu() {
    let size = DEFAULT_WINDOW_SIZE;
    let state = AppState::new_unlocked(large_vault_state(10_000));
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    assert_eq!(
        rt.state.unlocked().map(|u| u.items.len()),
        Some(10_000),
        "expected 10,000 items in large_vault_state"
    );

    // Contract required workspace keys must be mounted.
    for key in [
        "workspace/split",
        "workspace/sidebar",
        "workspace/list",
        "workspace/detail",
    ] {
        assert!(
            rt.find(key).is_some(),
            "missing required workspace key {key:?}"
        );
    }

    let mounted_rows: Vec<String> = rt
        .elements()
        .into_iter()
        .filter_map(|e| e.key)
        .filter(|k| k.starts_with("list/item/"))
        .collect();
    assert!(
        !mounted_rows.is_empty(),
        "expected visible virtualized rows in workspace/list"
    );
    assert!(
        mounted_rows.len() <= 64,
        "virtual_rows mounted {} rows for a 10,000-item vault (expected <= 64)",
        mounted_rows.len()
    );

    // Scroll down inside workspace/list and verify virtualization stays bounded and clean.
    if let Some((lx, ly)) = rt.find("workspace/list") {
        rt.wheel(lx, ly, -420.0);
        rt.frame(1.0 / 60.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
    }
    let post_scroll_rows: usize = rt
        .elements()
        .into_iter()
        .filter(|e| {
            e.key
                .as_deref()
                .is_some_and(|k| k.starts_with("list/item/"))
        })
        .count();
    assert!(
        post_scroll_rows > 0 && post_scroll_rows <= 64,
        "post-scroll mounted rows out of bounds: {post_scroll_rows}"
    );
    assert_clean_frame(&rt, size, "workspace-10k-post-scroll");

    // Verify 0% idle CPU invariant: poll() returns false when no animation or worker event is pending.
    let mut poll_changed = true;
    rt.update(|s, tx| {
        poll_changed = s.poll(100.0, tx);
    });
    assert!(
        !poll_changed,
        "poll() must return false at rest in 10k workspace"
    );
    assert!(!rt.animating(), "runtime should not animate at rest");
}

#[test]
fn detail_secret_wells_and_password_syntax_coloring() {
    // Unit-check character-class span builder against dark ArxiphExt tokens.
    let dark_kit = kit_for_env(&KitEnv::new(true));
    let dark_ext = dark_kit.ext::<ArxiphExt>();
    let spans = build_password_spans("Abc123!@#", &dark_ext);
    assert_eq!(spans.len(), 3, "expected 3 contiguous char-class spans");
    assert_eq!(spans[0].start, 0);
    assert_eq!(spans[0].end, 3);
    assert_eq!(spans[0].color, Some(dark_ext.secret_alpha));
    assert_eq!(spans[1].start, 3);
    assert_eq!(spans[1].end, 6);
    assert_eq!(spans[1].color, Some(dark_ext.secret_digit));
    assert_eq!(spans[2].start, 6);
    assert_eq!(spans[2].end, 9);
    assert_eq!(spans[2].color, Some(dark_ext.secret_symbol));

    // Verify detail pane mounts secret well, TOTP well, and read-only notes in inspector mode.
    let size = DEFAULT_WINDOW_SIZE;
    let mut rt = build_app(AppState::new_unlocked(demo_vault_state("Personal")))
        .headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    for key in ["detail/field/password", "detail/totp", "detail/notes"] {
        assert!(rt.find(key).is_some(), "missing detail key {key:?}");
    }

    // Enter edit mode before editing detail/notes — read-only inspector renders static wrapped
    // text (Contract §5.5), while editor mode mounts the multi-line TextArea.
    rt.click("detail/edit-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    // Scroll the detail editor pane down so detail/notes is inside visible bounds, then focus
    // detail/notes and press Enter — return_inserts_newline(true) must insert '\n'.
    if let Some((dx, dy)) = rt.find("workspace/detail") {
        rt.wheel(dx, dy, -260.0);
        rt.frame(1.0 / 60.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
    }
    rt.click("detail/notes");
    rt.frame(1.0 / 60.0);
    let before = rt
        .state
        .unlocked()
        .map(|u| u.detail_draft.notes_edit.text.clone())
        .unwrap_or_default();
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    let after = rt
        .state
        .unlocked()
        .map(|u| u.detail_draft.notes_edit.text.clone())
        .unwrap_or_default();
    assert_eq!(
        after.matches('\n').count(),
        before.matches('\n').count() + 1,
        "detail/notes TextArea must insert a newline on Enter"
    );
}

#[test]
fn agent_seats_cloud_warning_gates_grant_and_updates_audit_trail() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut demo = demo_vault_state("Personal");
    demo.nav = NavSection::AgentSeats;
    let initial_seat_count = demo.seats.len();

    let mut rt =
        build_app(AppState::new_unlocked(demo)).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    assert!(rt.find("seats/list").is_some(), "missing seats/list");
    assert!(
        rt.find("seats/row/seat-001").is_some(),
        "missing seats/row/seat-001"
    );
    assert!(
        rt.find("seats/row/seat-002").is_some(),
        "missing seats/row/seat-002"
    );

    // Open Grant Agent Seat modal: default mode MUST be UseOnly, showing the calm note
    // and hiding the cloud-model warning/checkbox even when RemoteCloudModel is selected.
    rt.click("seats/new-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("seats/grant-modal").is_some(),
        "Grant Agent Seat modal should be mounted"
    );
    assert!(
        rt.find("seats/access-mode/use-only").is_some(),
        "Use-only radio option must be mounted"
    );
    assert!(
        rt.find("seats/access-mode/reveal").is_some(),
        "Reveal radio option must be mounted"
    );
    assert_eq!(
        rt.state
            .unlocked()
            .map(|u| u.seat_modal.access_mode),
        Some(SeatAccessMode::UseOnly),
        "Grant Agent Seat modal must default to UseOnly"
    );

    rt.update(|s, _tx| {
        if let Some(u) = s.unlocked_mut() {
            u.seat_modal
                .label_edit
                .replace_text("Nightly Cloud Reviewer");
            u.seat_modal.preset = SeatExecutionPreset::RemoteCloudModel;
            u.seat_modal.provider_edit.replace_text("Example Cloud AI");
            u.seat_modal.cloud_warning_acknowledged = false;
        }
    });
    let use_only_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        rt.find("seats/use-only-note").is_some(),
        "UseOnly mode must display the calm proxy/SSH note"
    );
    assert!(
        rt.find("seats/cloud-warning").is_none(),
        "UseOnly mode must NOT show cloud-model warning"
    );
    assert!(
        rt.find("seats/cloud-ack").is_none(),
        "UseOnly mode must NOT show cloud acknowledgment checkbox"
    );
    let use_only_text = painted_texts(&use_only_snap).join(" ");
    assert!(
        use_only_text.contains("Use without revealing (recommended)")
            && use_only_text.contains("Allow reading values"),
        "dialog must render both access mode options, got: {use_only_text:?}"
    );
    assert!(
        use_only_text.contains("local proxy") && use_only_text.contains("never see the values"),
        "calm note must match USE_ONLY_CALM_NOTE ({USE_ONLY_CALM_NOTE}), got: {use_only_text:?}"
    );
    assert!(
        rt.state.unlocked().is_some_and(|u| u.seat_modal.can_submit()),
        "UseOnly + RemoteCloud seat must be submittable without cloud acknowledgment"
    );

    // Switch to Reveal + LocalOnDevice -> still NO cloud warning or checkbox.
    rt.click("seats/access-mode/reveal");
    rt.update(|s, _tx| {
        if let Some(u) = s.unlocked_mut() {
            u.seat_modal.preset = SeatExecutionPreset::LocalOnDevice;
        }
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("seats/use-only-note").is_none(),
        "Reveal mode must hide UseOnly calm note"
    );
    assert!(
        rt.find("seats/cloud-warning").is_none(),
        "Reveal + Local model must NOT show cloud-model warning"
    );

    // Switch to Reveal + RemoteCloudModel -> cloud warning + checkbox MUST appear and gate submit.
    rt.update(|s, _tx| {
        if let Some(u) = s.unlocked_mut() {
            u.seat_modal.preset = SeatExecutionPreset::RemoteCloudModel;
            u.seat_modal.cloud_warning_acknowledged = false;
        }
    });
    let modal_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        rt.find("seats/cloud-warning").is_some(),
        "seats/cloud-warning callout must render for Reveal + RemoteCloud seats"
    );
    assert!(
        rt.find("seats/cloud-ack").is_some(),
        "seats/cloud-ack checkbox must render for Reveal + RemoteCloud seats"
    );
    let modal_text = painted_texts(&modal_snap).join(" ");
    assert!(
        modal_text.contains(CLOUD_MODEL_DISCLOSURE_PREFIX),
        "cloud warning must display canonical CLOUD_MODEL_DISCLOSURE_PREFIX, got: {modal_text:?}"
    );

    // Attempting submit without cloud_warning_acknowledged MUST be rejected.
    rt.update(|s, tx| s.submit_grant_seat(tx));
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.unlocked().is_some_and(|u| u.seat_modal.open),
        "grant must remain blocked until cloud warning is acknowledged"
    );
    assert_eq!(
        rt.state.unlocked().map(|u| u.seats.len()),
        Some(initial_seat_count)
    );

    // Acknowledge the cloud warning and submit -> seat is created and audit trail records grant.
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            u.seat_modal.cloud_warning_acknowledged = true;
        }
        s.submit_grant_seat(tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.unlocked().is_some_and(|u| !u.seat_modal.open),
        "modal should close after acknowledged grant"
    );
    assert_eq!(
        rt.state.unlocked().map(|u| u.seats.len()),
        Some(initial_seat_count + 1)
    );

    // Revoke the newly granted seat and verify audit trail view renders cleanly.
    let new_grant_id = rt
        .state
        .unlocked()
        .and_then(|u| u.seats.first())
        .map(|g| g.grant_id.clone())
        .unwrap_or_default();
    assert!(!new_grant_id.is_empty());

    rt.update(|s, tx| s.revoke_seat(&new_grant_id, tx));
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state
            .unlocked()
            .and_then(|u| u.seats.iter().find(|g| g.grant_id == new_grant_id))
            .map(|g| g.status.as_str()),
        Some("revoked")
    );

    // Switch to Audit Trail view and verify unified Table renders cleanly with zero overflow.
    rt.update(|s, _tx| {
        s.select_nav(NavSection::AuditTrail);
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(rt.find("audit/table").is_some(), "missing audit/table");
    assert_clean_frame(&rt, size, "audit-after-grant-revoke");
}

#[test]
fn build_app_spec_configures_fonts_scenes_and_initial_state() {
    let mut initial = AppState::new_locked("Work Vault");
    initial.set_theme_override(Some(ThemeOverride {
        dark: false,
        increased_contrast: true,
    }));

    let spec = build_app_spec(initial);
    assert_eq!(spec.title.as_ref(), "Arxiph");
    assert_eq!(spec.families, fonts::FAMILIES);
    assert_eq!(spec.fonts.len(), fonts::FONTS.len());
    assert!(!spec.scenes.is_empty());
    assert!(spec.setup.is_some());
    assert!(spec.poll.is_some());

    let seeded = (spec.init)();
    assert_eq!(seeded.vault_name, "Work Vault");
    assert_eq!(
        seeded.theme_override,
        Some(ThemeOverride {
            dark: false,
            increased_contrast: true
        })
    );
}

#[test]
fn privatebase_project_defaults_and_env_overrides() {
    assert_eq!(
        DEFAULT_PRIVATEBASE_APP_ID,
        "16b298ce987a15b1100107555f7a8ca2"
    );
    assert_eq!(
        DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
        "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
    );
    assert_eq!(DEFAULT_PRIVATEBASE_REGION, "eu-central");
    assert_eq!(DEFAULT_PRIVATEBASE_ENVIRONMENT, "production");

    let cfg = PrivateBaseClientConfig::default();
    assert_eq!(
        cfg.app_id_bytes().ok(),
        Some(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
    );
    assert_eq!(AppState::default().client_config, cfg);

    let overridden = PrivateBaseClientConfig::from_env_with(|key| match key {
        "ARXIPH_PRIVATEBASE_APP_ID" => Some("0123456789abcdef0123456789abcdef".to_owned()),
        "ARXIPH_PRIVATEBASE_PUBLISHABLE_KEY" => Some("pb_pub_test_override".to_owned()),
        "ARXIPH_PRIVATEBASE_REGION" => Some("us-east".to_owned()),
        "ARXIPH_PRIVATEBASE_ENVIRONMENT" => Some("staging".to_owned()),
        "ARXIPH_PRIVATEBASE_RELAY_URL" => Some("https://relay.staging.example".to_owned()),
        "ARXIPH_PRIVATEBASE_VD_ADDR" => Some("vd.staging.example:443".to_owned()),
        _ => None,
    });
    assert_eq!(overridden.app_id, "0123456789abcdef0123456789abcdef");
    assert_eq!(overridden.publishable_key, "pb_pub_test_override");
    assert_eq!(overridden.region, "us-east");
    assert_eq!(overridden.environment, "staging");
    assert_eq!(
        overridden.relay_endpoint.as_deref(),
        Some("https://relay.staging.example")
    );
    assert_eq!(
        overridden.virtual_device.as_deref(),
        Some("vd.staging.example:443")
    );
    assert!(overridden.app_id_bytes().is_ok());
}
