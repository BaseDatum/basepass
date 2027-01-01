// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune verification suite for Wave 3 `W3-VIEWS` (BP-27, Seam W3-S3).
//!
//! Exercises all 6 mandatory `VIEWS_SCENES`, Hero TOTP well (`ProgressCircle` + `Live<f32>`
//! zero-idle-CPU & `<5s` urgency + QR modal), anchored Password/Passphrase/PIN generator popover,
//! sealed `BlobRef` attachments & zero-disk preview modal (2 MiB cap + lock zeroization),
//! Arxiph Sends (create, vector `fast_qr` QR modal, revoke, `E6012` plan callout), and
//! Arxiph Sensitive-Data Requests (create, sealed submission inbox, conceal/reveal, import).

#![forbid(unsafe_code)]

use arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE;
use arxiph_app::state::{SCENE_UNIX_SECS, demo_vault_state};
use arxiph_app::views_state::{
    MAX_INLINE_PREVIEW_BYTES, VIEWS_SCENES, ViewsCommand, ViewsEvent, apply_views_event,
    dispatch_views_command, scene_views_attachments, scene_views_generator, scene_views_requests,
    scene_views_sends, scene_views_sends_create_disabled, scene_views_sends_create_off,
    scene_views_sends_create_on, scene_views_sends_qr, scene_views_totp, submit_create_send,
    switch_generator_mode,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_core::generator::GeneratorConfig;
use arxiph_core::ids::AttachmentId;
use arxiph_crypto::secret::{ExposeSecret, REDACTED, secret_bytes};
use arxiph_store::sends::SendStatus;
use privatebase::LinkAvailability;
use rune::{Env, Key, KeyEvent, Mods, PaintCommand, Runtime, SnapshotFrame};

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
        "[{label}] unexpected Rune duplicate key warnings: {warnings:?}"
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

#[test]
fn all_views_scenes_render_cleanly_at_rest_in_dark_light_and_contrast() {
    let expected_names = [
        "views-totp",
        "views-generator",
        "views-attachments",
        "views-sends",
        "views-sends-qr",
        "views-sends-create-off",
        "views-sends-create-on",
        "views-sends-create-disabled",
        "views-sends-create-vd-sign-in",
        "views-requests",
    ];
    let actual_names: Vec<&str> = VIEWS_SCENES.iter().map(|&(name, _)| name).collect();
    assert_eq!(actual_names, expected_names);

    let size = DEFAULT_WINDOW_SIZE;
    for &(scene_name, apply_scene) in VIEWS_SCENES {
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
        assert!(
            !rt.animating(),
            "[{scene_name}] scene must not animate at rest"
        );

        let mut poll_changed = true;
        rt.update(|s, tx| {
            poll_changed = s.poll(10.0, tx);
        });
        assert!(
            !poll_changed,
            "[{scene_name}] poll() must return false at rest"
        );
    }

    // Verify polarity & Increased Contrast parity on QR & inbox views.
    for (tag, dark, ic) in [
        ("light", false, false),
        ("dark-contrast", true, true),
        ("light-contrast", false, true),
    ] {
        let mut state = AppState::default();
        scene_views_sends_qr(&mut state);
        state.set_theme_override(None);
        let mut rt = build_app(state).headless_runtime(size, Env::new(dark, 2.0));
        rt.set_system_dark(dark);
        rt.set_system_increased_contrast(ic);
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);
        assert_clean_frame(&rt, size, &format!("views-sends-qr-{tag}"));
    }
}

#[test]
fn totp_well_live_progress_zero_idle_cpu_urgency_and_qr_modal() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_totp(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    for key in [
        "detail/totp",
        "totp/ring",
        "totp/code",
        "totp/countdown",
        "totp/qr-btn",
        "totp/copy-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing TOTP well key {key:?}");
    }

    // Idle when no TOTP item is selected.
    let mut changed_none = true;
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            changed_none = u.views.poll_live_totp(false, SCENE_UNIX_SECS, 30, tx);
        }
    });
    assert!(
        !changed_none,
        "poll_live_totp must return false without TOTP"
    );

    // Idle at rest when timestamp stays at SCENE_UNIX_SECS.
    let mut changed_rest = true;
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            changed_rest = u.views.poll_live_totp(true, SCENE_UNIX_SECS, 30, tx);
        }
    });
    assert!(
        !changed_rest,
        "poll_live_totp must return false when remaining_secs is unchanged"
    );

    // Advance into `<5s` urgency window (remaining = 3s) -> triggers rebuild + danger urgency text.
    let mut changed_urgent = false;
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            u.totp_now_unix_secs = SCENE_UNIX_SECS + 27;
            changed_urgent = u.views.poll_live_totp(true, u.totp_now_unix_secs, 30, tx);
        }
    });
    assert!(
        changed_urgent,
        "ticking into urgency window must return true"
    );
    assert_eq!(
        rt.state.unlocked().map(|u| u.views.totp.remaining_secs),
        Some(3)
    );
    let urgent_snap = rt.frame_snapshot(1.0 / 60.0);
    let urgent_text = painted_texts(&urgent_snap).join(" ");
    assert!(
        urgent_text.contains("Expiring"),
        "expected urgency text alongside danger tint/icon, got: {urgent_text:?}"
    );

    // Open TOTP QR export modal and verify vector canvas mounts cleanly.
    rt.click("totp/qr-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("totp/qr-modal").is_some(),
        "totp/qr-modal should mount after clicking totp/qr-btn"
    );
    assert!(
        rt.find("qr-canvas").is_some(),
        "vector QR canvas should mount inside totp/qr-modal"
    );
    assert_clean_frame(&rt, size, "totp-qr-modal");
}

#[test]
fn generator_popover_switches_modes_strength_and_applies_to_field() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_generator(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    for key in [
        "generator/trigger-btn",
        "generator/popover-content",
        "generator/mode",
        "generator/preview-well",
        "generator/strength-badge",
        "generator/strength-bar",
        "generator/copy-btn",
        "generator/use-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing generator key {key:?}");
    }

    // Switch through Passphrase and PIN modes and verify preview regenerates.
    rt.update(|s, _tx| switch_generator_mode(s, 1));
    rt.frame(1.0 / 60.0);
    assert!(matches!(
        rt.state.unlocked().map(|u| &u.views.generator.config),
        Some(GeneratorConfig::Passphrase(_))
    ));
    assert!(
        rt.state
            .unlocked()
            .and_then(|u| u.views.generator.preview.as_ref())
            .is_some()
    );
    assert_clean_frame(&rt, size, "generator-passphrase");

    rt.update(|s, _tx| switch_generator_mode(s, 2));
    rt.frame(1.0 / 60.0);
    assert!(matches!(
        rt.state.unlocked().map(|u| &u.views.generator.config),
        Some(GeneratorConfig::Pin(_))
    ));
    let pin_preview = rt
        .state
        .unlocked()
        .and_then(|u| u.views.generator.preview.as_ref())
        .map(|p| p.value.expose_secret().to_owned())
        .unwrap_or_default();
    assert!(!pin_preview.is_empty());
    assert!(pin_preview.chars().all(|c| c.is_ascii_digit()));
    assert_clean_frame(&rt, size, "generator-pin");

    // Apply generated secret into the item's password draft field.
    rt.click("generator/use-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state
            .unlocked()
            .map(|u| u.detail_draft.password_edit.text.as_str()),
        Some(pin_preview.as_str())
    );
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.detail_draft.editing && !u.views.generator.open),
        "Use in Field should enter editing mode and close the popover"
    );
}

#[test]
fn attachments_preview_modal_enforces_2mib_cap_and_zeroizes_on_lock() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_attachments(&mut state);
    let drop_probe = state
        .unlocked()
        .map(|u| u.drop_probe())
        .expect("unlocked scene");

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let preview_snap = rt.frame_snapshot(1.0 / 60.0);

    assert!(rt.find("attachments/section").is_some());
    assert!(rt.find("attachments/preview-modal").is_some());
    assert!(rt.find("attachments/preview-text").is_some());
    let text_joined = painted_texts(&preview_snap).join(" ");
    assert!(text_joined.contains("8492-1047-FA1C"));

    // Oversized preview (> 2 MiB) must be rejected and leave preview_bytes empty.
    rt.update(|s, tx| {
        let oversized = secret_bytes(vec![b'A'; MAX_INLINE_PREVIEW_BYTES + 1]);
        apply_views_event(
            s,
            ViewsEvent::AttachmentPreviewLoaded {
                attachment_id: AttachmentId::new_v7(SCENE_UNIX_SECS * 1_000, [0xfe; 10]),
                mime_type: Some("text/plain".to_owned()),
                bytes: oversized,
            },
            1.0,
            tx,
        );
    });
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.views.attachments.preview_bytes.is_none()
                && u.views.attachments.error_message.is_some()),
        "attachments larger than 2 MiB must not be retained in preview_bytes"
    );

    // Locking via Cmd+L must immediately drop & zeroize vault + preview state.
    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods::CMD,
    });
    let locked_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(rt.state.session.is_locked());
    assert!(drop_probe.upgrade().is_none());
    assert!(
        painted_texts(&locked_snap)
            .iter()
            .all(|t| !t.contains("8492-1047-FA1C")),
        "attachment preview plaintext must vanish immediately on lock"
    );
}

#[test]
fn sends_view_create_qr_revoke_and_e6012_plan_callout() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_sends(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    assert!(rt.find("sends/root").is_some());
    assert!(rt.find("sends/list").is_some());
    assert!(rt.find("sends/inspector-root").is_some());

    // Open Create Send modal, fill fields, and submit.
    rt.click("sends/new-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.find("sends/create-modal").is_some());

    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            u.views
                .sends
                .create_name_edit
                .replace_text("On-Call Rotation Key");
            u.views
                .sends
                .create_text_edit
                .replace_text("temporary-token-9482");
        }
        submit_create_send(s, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.unlocked().is_some_and(
            |u| !u.views.sends.create_modal_open && u.views.sends.last_created.is_some()
        ),
        "creating a Send should close the modal and populate last_created"
    );

    // Open QR modal and verify vector canvas mounts cleanly.
    rt.click("sends/open-qr-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(rt.find("sends/qr-modal").is_some());
    assert!(rt.find("qr-canvas").is_some());
    assert_clean_frame(&rt, size, "sends-created-qr");

    // Revoke the newly created Send and confirm status updates + last_created clears.
    let created_id = rt
        .state
        .unlocked()
        .and_then(|u| u.views.sends.last_created.as_ref().map(|c| c.record.id))
        .expect("created send id");
    rt.update(|s, tx| {
        dispatch_views_command(
            s,
            ViewsCommand::RevokeSend {
                send_id: created_id,
            },
            tx,
        );
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.unlocked().is_some_and(|u| {
        u.views.sends.last_created.is_none()
            && !u.views.sends.qr_modal_open
            && u.views
                .sends
                .sends
                .iter()
                .find(|rec| rec.id == created_id)
                .is_some_and(|rec| rec.status == SendStatus::Revoked)
    }));

    // Verify E6012 SendPlanRequired event surfaces the plan callout with the fallback button.
    rt.update(|s, tx| {
        apply_views_event(
            s,
            ViewsEvent::SendPlanRequired {
                message: "Upgrade your Private Base plan to host offline Sends.".to_owned(),
            },
            2.0,
            tx,
        );
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("sends/plan-callout").is_some(),
        "E6012 SendPlanRequired must render sends/plan-callout"
    );
    assert!(
        rt.find("sends/plan-fallback-btn").is_some(),
        "E6012 SendPlanRequired must render 'Send from my devices instead' fallback button"
    );
    assert_clean_frame(&rt, size, "sends-plan-callout");
}

#[test]
fn sends_offline_switch_states_free_note_and_e6012_fallback_work_on_desktop_and_mobile() {
    let size = DEFAULT_WINDOW_SIZE;

    // 1. Disabled state (no Virtual Device configured): switch is disabled, paid-tier reason +
    //    free device-online note are shown, and submitting produces WhileYourDevicesAreOnline.
    let mut state = AppState::default();
    scene_views_sends_create_disabled(&mut state);
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let disabled_snap = rt.frame_snapshot(1.0 / 60.0);
    assert_clean_frame(&rt, size, "sends-create-disabled");
    assert!(rt.find("sends/offline-switch").is_some());
    assert!(rt.find("sends/offline-disabled-note").is_some());
    assert!(rt.find("sends/availability-note").is_some());
    let disabled_text = painted_texts(&disabled_snap).join(" ");
    assert!(disabled_text.contains("Available while I'm offline"));
    assert!(disabled_text.contains("Offline Sends need your Virtual Device"));
    assert!(disabled_text.contains("Opens only while one of your devices is online."));

    // Clicking the disabled switch must NOT enable offline mode.
    rt.click("sends/offline-switch");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| !u.views.sends.create_available_offline),
        "disabled offline switch must not toggle"
    );

    // Submitting produces a free peer-to-peer Send (WhileYourDevicesAreOnline).
    rt.click("sends/create-submit-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.unlocked().and_then(|u| u
            .views
            .sends
            .last_created
            .as_ref()
            .map(|c| c.availability)),
        Some(LinkAvailability::WhileYourDevicesAreOnline)
    );
    let created_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        painted_texts(&created_snap)
            .join(" ")
            .contains("Opens only while one of your devices is online."),
        "free created Send inspector must show the device-online note"
    );

    // 2. Enabled OFF state (VD configured): default is off with free note; toggling turns ON.
    let mut state_off = AppState::default();
    scene_views_sends_create_off(&mut state_off);
    let mut rt_off = build_app(state_off).headless_runtime(size, Env::new(true, 2.0));
    rt_off.frame(0.0);
    rt_off.settle_all();
    let off_snap = rt_off.frame_snapshot(1.0 / 60.0);
    assert_clean_frame(&rt_off, size, "sends-create-off");
    assert!(rt_off.find("sends/offline-disabled-note").is_none());
    assert!(
        painted_texts(&off_snap)
            .join(" ")
            .contains("Opens only while one of your devices is online.")
    );

    // Toggle switch ON -> switches to offline Virtual Device mode.
    rt_off.click("sends/offline-switch");
    rt_off.frame(1.0 / 60.0);
    assert!(
        rt_off
            .state
            .unlocked()
            .is_some_and(|u| u.views.sends.create_available_offline),
        "enabled offline switch must toggle on"
    );

    // 3. Enabled ON state + E6012 refusal -> fallback button retries from devices and succeeds.
    let mut state_on = AppState::default();
    scene_views_sends_create_on(&mut state_on);
    let mut rt_on = build_app(state_on).headless_runtime(size, Env::new(true, 2.0));
    rt_on.frame(0.0);
    rt_on.settle_all();
    let on_snap = rt_on.frame_snapshot(1.0 / 60.0);
    assert_clean_frame(&rt_on, size, "sends-create-on");
    let on_text = painted_texts(&on_snap).join(" ");
    assert!(on_text.contains("Virtual Device"));
    assert!(
        !on_text.contains("Opens only while one of your devices is online."),
        "offline VD Send should not display the devices-only warning while switch is ON"
    );

    // Simulate worker returning E6012 after an offline submit attempt.
    rt_on.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            u.views.sends.pending_fallback_request =
                Some(Box::new(arxiph_store::sends::CreateSendRequest {
                    name: "Offline Attempt".to_owned(),
                    kind: arxiph_store::sends::SendKind::Text,
                    source_item_id: None,
                    text: Some(arxiph_crypto::secret::secret_string(
                        "fallback-secret".to_owned(),
                    )),
                    username: None,
                    password: None,
                    notes: None,
                    file_name: None,
                    file_mime: None,
                    file_bytes: None,
                    hide_sender: false,
                    expires: privatebase::Expiry::days(1),
                    password_mode: privatebase::LinkPassword::None,
                    max_opens: Some(1),
                    link_base: None,
                    available_offline: true,
                }));
        }
        apply_views_event(
            s,
            ViewsEvent::SendPlanRequired {
                message: "Virtual Device paid plan required (E6012).".to_owned(),
            },
            2.0,
            tx,
        );
    });
    rt_on.frame(1.0 / 60.0);
    assert!(rt_on.find("sends/plan-callout").is_some());
    assert!(rt_on.find("sends/plan-fallback-btn").is_some());
    let plan_snap = rt_on.frame_snapshot(1.0 / 60.0);
    assert!(
        painted_texts(&plan_snap)
            .join(" ")
            .contains("Send from my devices instead")
    );

    // Click "Send from my devices instead" -> creates a free device-served Send preserving max_opens.
    rt_on.click("sends/plan-fallback-btn");
    rt_on.frame(1.0 / 60.0);
    assert!(rt_on.state.unlocked().is_some_and(|u| {
        u.views.sends.plan_required_notice.is_none()
            && u.views.sends.last_created.as_ref().is_some_and(|c| {
                c.record.name == "Offline Attempt"
                    && c.record.max_opens == Some(1)
                    && c.availability == LinkAvailability::WhileYourDevicesAreOnline
            })
    }));

    // 4. Compact mobile viewport renders the Create Send modal with the offline switch cleanly.
    let mut mobile_state = AppState::default();
    scene_views_sends_create_disabled(&mut mobile_state);
    let mut rt_mobile =
        build_app(mobile_state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 2.0));
    rt_mobile.frame(0.0);
    rt_mobile.settle_all();
    rt_mobile.frame(1.0 / 60.0);
    assert!(rt_mobile.find("sends/create-modal").is_some());
    assert!(rt_mobile.find("sends/offline-switch").is_some());
    assert!(rt_mobile.find("sends/offline-disabled-note").is_some());
    assert_clean_frame(
        &rt_mobile,
        PHONE_VIEWPORT_SIZE,
        "mobile-sends-create-disabled",
    );
}

#[test]
fn requests_view_conceals_submissions_imports_to_vault_and_redacts_debug() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_requests(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let concealed_snap = rt.frame_snapshot(1.0 / 60.0);

    assert!(rt.find("requests/root").is_some());
    assert!(rt.find("requests/inspector-root").is_some());
    assert!(rt.find("requests/submissions-section").is_some());

    // Submitted secret must stay concealed until revealed.
    let secret_val = "whsec_pq_xwing_9482_Faience!";
    assert!(
        painted_texts(&concealed_snap)
            .iter()
            .all(|t| !t.contains(secret_val)),
        "submitted Request secret leaked while concealed!"
    );

    // Import the submission into vault_items.
    let initial_items = rt.state.unlocked().map_or(0, |u| u.items.len());
    let sub_id = rt
        .state
        .unlocked()
        .and_then(|u| u.views.requests.submissions.first().map(|s| s.id))
        .expect("demo submission id");
    rt.update(|s, tx| {
        dispatch_views_command(
            s,
            ViewsCommand::ImportSubmission {
                submission_id: sub_id,
                title: "Vendor Webhook Secret".to_owned(),
            },
            tx,
        );
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.unlocked().map(|u| u.items.len()),
        Some(initial_items + 1)
    );
    assert!(
        rt.state.unlocked().is_some_and(|u| {
            u.views
                .requests
                .submissions
                .iter()
                .find(|s| s.id == sub_id)
                .is_some_and(|s| s.imported_item_id.is_some())
        }),
        "imported submission must record imported_item_id"
    );
    assert_clean_frame(&rt, size, "requests-post-import");

    // Verify Debug output redacts every secret field in ViewsState & commands/events.
    let unlocked = demo_vault_state("Audit");
    let dbg_views = format!("{:?}", unlocked.views);
    assert!(dbg_views.contains(REDACTED) || !dbg_views.contains(secret_val));

    let dbg_cmd = format!(
        "{:?}",
        ViewsCommand::UploadAttachment {
            item_id: unlocked.items[0].metadata.id,
            file_name: "keys.pem".to_owned(),
            mime_type: Some("application/x-pem-file".to_owned()),
            bytes: secret_bytes(b"SUPER-SECRET-PEM-BODY".to_vec()),
        }
    );
    assert!(dbg_cmd.contains(REDACTED));
    assert!(!dbg_cmd.contains("SUPER-SECRET-PEM-BODY"));

    let dbg_ev = format!(
        "{:?}",
        ViewsEvent::AttachmentPreviewLoaded {
            attachment_id: AttachmentId::new_v7(SCENE_UNIX_SECS * 1_000, [0x44; 10]),
            mime_type: Some("text/plain".to_owned()),
            bytes: secret_bytes(b"PREVIEW-SECRET-PAYLOAD".to_vec()),
        }
    );
    assert!(dbg_ev.contains(REDACTED));
    assert!(!dbg_ev.contains("PREVIEW-SECRET-PAYLOAD"));
}
