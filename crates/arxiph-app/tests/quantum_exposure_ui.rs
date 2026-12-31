// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune verification tests for the Quantum exposure section and CNSA 2.0 vault security
//! level settings UI across desktop, tablet, and phone viewports in light and dark themes.

#![forbid(unsafe_code)]

use arxiph_app::feature_views_state::{
    QUANTUM_SECURITY_SCENES, scene_quantum_exposure_dark, scene_quantum_exposure_empty_dark,
    scene_settings_security_blocked_dark, scene_settings_security_cnsa_dark,
};
use arxiph_app::{AppState, build_app};
use arxiph_watchtower::{
    PENDING_PRIVATE_BASE_LABEL, QUANTUM_EXPOSURE_CLASSICAL_BADGE, QUANTUM_EXPOSURE_EMPTY_STATE,
    QUANTUM_EXPOSURE_SECTION_TITLE,
};
use rune::{Env, PaintCommand, Runtime, SnapshotFrame};

fn join_painted_texts(frame: &SnapshotFrame) -> String {
    let mut out = String::new();
    for cmd in &frame.snapshot.commands {
        if let PaintCommand::Text(run) = cmd {
            let piece = &run.display[run.bytes.clone()];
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
            out.push_str(piece);
        }
    }
    out
}

fn assert_clean_layout(rt: &Runtime<AppState>, window_size: (f32, f32), label: &str) {
    let warnings = rt.key_warnings().unwrap_or(&[]);
    assert!(
        warnings.is_empty(),
        "[{label}] duplicate Rune keys: {warnings:?}"
    );
    let elements = rt.elements();
    assert!(!elements.is_empty(), "[{label}] expected mounted elements");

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
fn quantum_exposure_populated_and_empty_states_render_exact_copy() {
    // 1. Populated scene: flags classical passkeys, SSH key (with Rotate), FIDO2 hardware key,
    //    ratchet Ed25519 exception, and pending Private Base transport; excludes ML-DSA-65 passkey.
    let mut state = AppState::default();
    scene_quantum_exposure_dark(&mut state);
    let mut rt = build_app(state).headless_runtime((1280.0, 2000.0), Env::new(true, 2.0));
    rt.set_system_dark(true);
    rt.set_strict_keys(true);
    rt.frame(0.0);
    rt.settle_all();
    let frame = rt.frame_snapshot(1.0 / 60.0);
    assert_clean_layout(&rt, (1280.0, 2000.0), "quantum-exposure-dark");

    let painted = join_painted_texts(&frame);
    assert!(
        painted.contains(QUANTUM_EXPOSURE_SECTION_TITLE),
        "missing Quantum exposure heading in: {painted}"
    );
    assert!(
        painted.contains(QUANTUM_EXPOSURE_CLASSICAL_BADGE),
        "missing Classical badge"
    );
    assert!(
        painted.contains("GitHub Enterprise Passkey"),
        "expected classical passkey row"
    );
    assert!(
        painted.contains("Production Bastion Key"),
        "expected classical SSH key row"
    );
    assert!(
        painted.contains("YubiKey 5C NFC"),
        "expected FIDO2 hardware key row"
    );
    assert!(painted.contains("Rotate"), "expected Rotate action button");
    assert!(
        painted.contains("Share message frames (Private Base ratchet)"),
        "expected named Ed25519 ratchet exception row"
    );
    assert!(
        !painted.contains(PENDING_PRIVATE_BASE_LABEL),
        "pending Private Base transport rows must clear automatically through probe_private_base_pq_posture()"
    );
    assert!(
        !painted.contains("Post-Quantum Vault Passkey"),
        "ML-DSA-65 passkey must NOT be flagged in Quantum exposure"
    );

    // 2. Empty vault state (contains TOTP login + ML-DSA-65 passkey): exact empty copy rendered.
    let mut empty_state = AppState::default();
    scene_quantum_exposure_empty_dark(&mut empty_state);
    let mut rt_empty =
        build_app(empty_state).headless_runtime((1280.0, 1800.0), Env::new(true, 2.0));
    rt_empty.set_system_dark(true);
    rt_empty.set_strict_keys(true);
    rt_empty.frame(0.0);
    rt_empty.settle_all();
    let empty_frame = rt_empty.frame_snapshot(1.0 / 60.0);
    assert_clean_layout(&rt_empty, (1280.0, 1800.0), "quantum-exposure-empty-dark");

    let empty_painted = join_painted_texts(&empty_frame);
    assert!(
        empty_painted.contains(QUANTUM_EXPOSURE_EMPTY_STATE),
        "expected exact empty state string, got: {empty_painted}"
    );
}

#[test]
fn settings_security_cnsa_and_blocked_refusal_render_cleanly_across_breakpoints() {
    let viewports = [
        ("desktop", (1280.0_f32, 900.0_f32)),
        ("tablet", (834.0_f32, 900.0_f32)),
        ("phone", (390.0_f32, 844.0_f32)),
    ];

    for &(scene_name, apply_scene) in QUANTUM_SECURITY_SCENES {
        for &(vp_name, size) in &viewports {
            let mut state = AppState::default();
            apply_scene(&mut state);
            let dark = state.theme_override.is_none_or(|ov| ov.dark);
            let mut rt = build_app(state).headless_runtime(size, Env::new(dark, 2.0));
            rt.set_system_dark(dark);
            rt.set_strict_keys(true);
            rt.frame(0.0);
            rt.settle_all();
            let _frame = rt.frame_snapshot(1.0 / 60.0);
            assert_clean_layout(&rt, size, &format!("{scene_name}/{vp_name}"));
        }
    }

    // Verify CNSA 2.0 active suite copy in Settings › Security.
    let mut cnsa_state = AppState::default();
    scene_settings_security_cnsa_dark(&mut cnsa_state);
    let mut rt_cnsa = build_app(cnsa_state).headless_runtime((1280.0, 1100.0), Env::new(true, 2.0));
    rt_cnsa.set_system_dark(true);
    rt_cnsa.frame(0.0);
    rt_cnsa.settle_all();
    let cnsa_painted = join_painted_texts(&rt_cnsa.frame_snapshot(1.0 / 60.0));
    assert!(
        cnsa_painted
            .to_ascii_uppercase()
            .contains("POST-QUANTUM SECURITY LEVEL"),
        "missing Post-Quantum Security Level heading in: {cnsa_painted}"
    );
    assert!(cnsa_painted.contains("CNSA 2.0"));
    assert!(cnsa_painted.contains("ML-KEM-1024"));
    assert!(cnsa_painted.contains("ML-DSA-87"));

    // Verify incompatible participant refusal callout lists blocking seat and device.
    let mut blocked_state = AppState::default();
    scene_settings_security_blocked_dark(&mut blocked_state);
    let mut rt_blocked =
        build_app(blocked_state).headless_runtime((1280.0, 1100.0), Env::new(true, 2.0));
    rt_blocked.set_system_dark(true);
    rt_blocked.frame(0.0);
    rt_blocked.settle_all();
    let blocked_painted = join_painted_texts(&rt_blocked.frame_snapshot(1.0 / 60.0));
    assert!(blocked_painted.contains("Re-enrollment required for CNSA 2.0"));
    assert!(blocked_painted.contains("Claude Code Seat"));
    assert!(blocked_painted.contains("Owner iPad"));
}
