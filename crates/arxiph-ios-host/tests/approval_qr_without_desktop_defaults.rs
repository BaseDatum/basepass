// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression for the TestFlight "Action required: no local vault path is configured." failure
//! of Step 2b's approval-QR action.
//!
//! Each scenario re-executes this test binary with an empty environment (no `HOME`,
//! `ARXIPH_DATA_DIR`, or `XDG_*`), a read-only working directory, and the in-memory keystore, then
//! configures the app exactly as the iOS Swift host does through `arxiph_ios_rune_configure` and
//! presses **Show This Phone's Code** (the approval-QR action). It must produce a
//! `privatebase-recover://` code with no error and must not write anything to desktop defaults.

#![cfg(not(target_os = "ios"))]

mod common;

use std::time::Duration;

use arxiph_app::onboarding_state::OnboardingStep;
use arxiph_app::prepare_mobile_live_state;
use common::{
    CHILD_MARKER, child_container, configure_ios_host, phone_runtime, poll_until,
    run_isolated_child, shutdown,
};

fn press_approval_qr_action_and_expect_code() {
    let container = child_container();
    let db = configure_ios_host(&container, None, None);
    if std::env::var("ARXIPH_TEST_SCENARIO").as_deref() == Ok("unopenable-placeholder") {
        // A first-run placeholder that cannot be opened (the device-side condition that left the
        // worker without a vault path): the recovery request must still use the configured path.
        std::fs::write(&db, b"not a sqlite database").expect("write placeholder");
    }

    let resolved = arxiph_app::resolve_mobile_vault_path();
    assert_eq!(resolved, db, "host-configured App Group path must win");

    let mut rt = phone_runtime(prepare_mobile_live_state(resolved));
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.onboarding()
            .is_some_and(|o| o.step == OnboardingStep::Welcome)
    }));
    // Give the worker time to finish (or fail) its first `OpenVault`.
    let _ = poll_until(&mut rt, Duration::from_millis(800), |_| false);

    rt.click("onboarding/welcome-continue-btn");
    common::settle(&mut rt);
    rt.click("onboarding/choose-join-btn");
    common::settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::JoinDevice)
    );
    rt.click("onboarding/join-show-code-btn");

    let got_code = poll_until(&mut rt, Duration::from_secs(20), |s| {
        s.onboarding().is_some_and(|o| {
            o.qr_request_uri
                .as_deref()
                .is_some_and(|u| u.starts_with("privatebase-recover://v1/"))
        })
    });
    let ob = rt.state.onboarding().expect("still onboarding");
    assert!(
        got_code,
        "approval QR was not generated; onboarding error: {:?}",
        ob.error_message
    );
    assert_eq!(
        ob.error_message, None,
        "approval QR must not raise an error"
    );
    eprintln!("approval QR request generated for {}", db.display());
    shutdown(&mut rt);
}

#[test]
fn approval_qr_succeeds_through_ffi_without_desktop_defaults() {
    if std::env::var_os(CHILD_MARKER).is_some() {
        press_approval_qr_action_and_expect_code();
        return;
    }
    let out = run_isolated_child(
        "approval_qr_succeeds_through_ffi_without_desktop_defaults",
        &[("ARXIPH_TEST_SCENARIO", "fresh")],
    );
    assert!(out.contains("approval QR request generated"), "{out}");
}

#[test]
fn approval_qr_succeeds_when_first_open_failed() {
    if std::env::var_os(CHILD_MARKER).is_some() {
        press_approval_qr_action_and_expect_code();
        return;
    }
    let out = run_isolated_child(
        "approval_qr_succeeds_when_first_open_failed",
        &[("ARXIPH_TEST_SCENARIO", "unopenable-placeholder")],
    );
    assert!(out.contains("approval QR request generated"), "{out}");
}
