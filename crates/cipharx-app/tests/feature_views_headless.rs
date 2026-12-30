// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune verification suite for Wave 4 `W4-APP-VIEWS` (T22, Seam W4-S5).
//!
//! Exercises all 4 mandatory `FEATURE_VIEWS_SCENES` (`views-watchtower`, `views-shared-vaults`,
//! `views-import-export`, `views-passkeys`) across Dark, Light, and Increased Contrast modes,
//! verifying 0 duplicate sibling keys (`strict_keys(true)`), 0 layout overflows, 0 animating
//! frames and `poll() == false` at rest, opt-in HIBP guardrails, Shared Vault isolation &
//! invite modal Escape dismissal, first-class Bitwarden preview/commit & account-restricted
//! detection, `.privatebase-backup` v1 warning, PQ ML-DSA vs classical passkey badges, lock
//! zeroization, and `Debug` secret redaction.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use cipharx_app::feature_views_state::{
    FEATURE_VIEWS_SCENES, FeatureViewsCommand, FeatureViewsEvent, ImportWizardStep,
    WatchtowerFilter, dispatch_feature_views_command, scene_views_import_export,
    scene_views_passkeys, scene_views_shared_vaults, scene_views_watchtower, submit_import_commit,
    submit_import_preview, submit_shared_invite,
};
use cipharx_app::{AppState, DEFAULT_WINDOW_SIZE, NavSection, build_app};
use cipharx_crypto::secret::{REDACTED, secret_bytes, secret_string};
use cipharx_import::backup::PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING;
use cipharx_import::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ExportFormat, ImportFormat};
use cipharx_store::VaultRole;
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
fn all_feature_views_scenes_render_cleanly_at_rest_in_dark_light_and_contrast() {
    let expected_names = [
        "views-watchtower",
        "views-shared-vaults",
        "views-import-export",
        "views-passkeys",
        "views-travel-mode",
        "views-emergency-access",
    ];
    let actual_names: Vec<&str> = FEATURE_VIEWS_SCENES.iter().map(|&(name, _)| name).collect();
    assert_eq!(actual_names, expected_names);

    let size = DEFAULT_WINDOW_SIZE;
    for &(scene_name, apply_scene) in FEATURE_VIEWS_SCENES {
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

        // Verify Light, Dark Increased Contrast, and Light Increased Contrast parity.
        for (tag, test_dark, test_ic) in [
            ("light", false, false),
            ("dark-contrast", true, true),
            ("light-contrast", false, true),
        ] {
            let mut variant_state = AppState::default();
            apply_scene(&mut variant_state);
            variant_state.set_theme_override(None);
            let mut vrt = build_app(variant_state).headless_runtime(size, Env::new(test_dark, 2.0));
            vrt.set_system_dark(test_dark);
            vrt.set_system_increased_contrast(test_ic);
            vrt.frame(0.0);
            vrt.settle_all();
            vrt.frame(1.0 / 60.0);
            assert_clean_frame(&vrt, size, &format!("{scene_name}-{tag}"));
        }
    }
}

#[test]
fn watchtower_view_filters_hibp_opt_in_and_jumps_to_affected_item() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_watchtower(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let snap = rt.frame_snapshot(1.0 / 60.0);

    for key in [
        "watchtower/root",
        "watchtower/score-ring",
        "watchtower/filters",
        "watchtower/hibp-privacy-callout",
        "watchtower/hibp-opt-in-switch",
        "watchtower/hibp-scan-btn",
        "watchtower/findings",
        "watchtower/inspector-root",
        "watchtower/inspector-open-item-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing Watchtower key {key:?}");
    }

    let joined = join_painted_texts(&snap);
    assert!(
        joined.contains("Add-Padding: true"),
        "expected HIBP privacy notice mentioning Add-Padding: true, got: {joined:?}"
    );

    // HIBP must default to opted-out and fail closed if triggered before opt-in.
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| !u.feature_views.watchtower.hibp_opt_in)
    );
    rt.update(|s, tx| {
        dispatch_feature_views_command(s, FeatureViewsCommand::RunOptInHibpScan, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .unlocked()
            .and_then(|u| u.feature_views.watchtower.last_hibp_error.as_deref())
            .is_some_and(|msg| msg.contains("Enable opt-in"))
    );

    // Toggle opt-in switch and filter by Weak passwords.
    rt.click("watchtower/hibp-opt-in-switch");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.feature_views.watchtower.hibp_opt_in)
    );

    rt.click("watchtower/filter/weak");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state
            .unlocked()
            .map(|u| u.feature_views.watchtower.filter),
        Some(WatchtowerFilter::Weak)
    );
    assert_clean_frame(&rt, size, "watchtower-weak-filter");

    // Jump directly to the affected vault item from the inspector button.
    let expected_item_id = rt
        .state
        .unlocked()
        .and_then(|u| {
            let idx = u.feature_views.watchtower.selected_finding_index?;
            u.feature_views
                .watchtower
                .report
                .as_ref()?
                .findings
                .get(idx)
                .map(|f| f.item_id)
        })
        .expect("selected weak finding item_id");

    rt.click("watchtower/inspector-open-item-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.unlocked().map(|u| &u.nav), Some(&NavSection::All));
    assert_eq!(
        rt.state.unlocked().and_then(|u| u.selected_id),
        Some(expected_item_id)
    );
}

#[test]
fn shared_vaults_view_isolation_notice_invite_modal_and_evidence_export() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_shared_vaults(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let snap = rt.frame_snapshot(1.0 / 60.0);

    for key in [
        "shared-vaults/root",
        "shared-vaults/personal-isolation-callout",
        "shared-vaults/members-section",
        "shared-vaults/rotation-card",
        "shared-vaults/evidence-card",
        "shared-vaults/export-evidence-btn",
        "shared-vaults/invite-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing Shared Vaults key {key:?}");
    }

    let joined = join_painted_texts(&snap);
    assert!(
        joined.contains("Personal vault is never tenant-escrowed"),
        "missing mandatory personal-vault isolation notice, got: {joined:?}"
    );
    for role_word in ["Owner", "Admin", "Editor", "Viewer"] {
        assert!(
            joined.contains(role_word),
            "expected RBAC role {role_word:?} in Shared Vaults scene"
        );
    }

    // Open Invite Member Dialog and verify Escape dismisses it cleanly.
    rt.click("shared-vaults/invite-btn");
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("shared-vaults/invite-modal").is_some(),
        "shared-vaults/invite-modal should mount"
    );
    assert_clean_frame(&rt, size, "shared-vaults-invite-modal");

    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| !u.feature_views.shared_vaults.invite_modal_open),
        "Escape must close shared-vaults/invite-modal"
    );

    // Create a member invite and confirm invite URI is populated and redacted in Debug.
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            u.feature_views.shared_vaults.invite_modal_open = true;
            u.feature_views
                .shared_vaults
                .invite_label_edit
                .replace_text("Jordan — Release Eng");
            u.feature_views.shared_vaults.invite_role = VaultRole::Viewer;
        }
        submit_shared_invite(s, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.unlocked().is_some_and(|u| {
        !u.feature_views.shared_vaults.invite_modal_open
            && u.feature_views.shared_vaults.last_invite_uri.is_some()
    }));
    let dbg = format!(
        "{:?}",
        rt.state
            .unlocked()
            .expect("unlocked")
            .feature_views
            .shared_vaults
    );
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains("privatebase://share/v1/"));

    // Trigger .pbevidence export and verify verified_offline report updates.
    rt.click("shared-vaults/export-evidence-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.unlocked().is_some_and(|u| {
        u.feature_views
            .shared_vaults
            .last_evidence_report
            .as_ref()
            .is_some_and(|r| r.verified_offline)
    }));
}

#[test]
fn import_export_bitwarden_preview_account_restricted_and_zeroization() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_import_export(&mut state);
    let drop_probe = state
        .unlocked()
        .map(|u| u.drop_probe())
        .expect("unlocked scene");

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let preview_snap = rt.frame_snapshot(1.0 / 60.0);

    for key in [
        "import-export/root",
        "import-export/preview-card",
        "import-export/preview-metrics",
        "import-export/preview-types",
        "import-export/commit-btn",
        "import-export/inspector-root",
        "import-export/backup-v1-callout",
        "import-export/export-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing Import/Export key {key:?}");
    }

    let preview_text = join_painted_texts(&preview_snap);
    assert!(
        preview_text.contains(PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING)
            || preview_text.contains("exclude binary file attachments"),
        "expected v1 .privatebase-backup attachment exclusion warning, got: {preview_text:?}"
    );

    // 1. Account-restricted Bitwarden JSON MUST surface BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE.
    let account_restricted_json = br#"{
        "encrypted": true,
        "passwordProtected": false,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC"
    }"#;
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            let ie = &mut u.feature_views.import_export;
            ie.reset_import_wizard();
            ie.selected_import_format = ImportFormat::BitwardenEncryptedJson;
            ie.source_file_name = Some("restricted.json".to_owned());
            ie.source_bytes = Some(secret_bytes(account_restricted_json.to_vec()));
            ie.step = ImportWizardStep::Configure;
        }
        submit_import_preview(s, tx);
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state
            .unlocked()
            .and_then(|u| u.feature_views.import_export.error_message.as_deref()),
        Some(BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE)
    );
    assert!(rt.find("import-export/error-callout").is_some());

    // 2. Real unencrypted Bitwarden JSON preview -> commit -> source bytes & password wiped!
    let bitwarden_json = br#"{
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "Migrated" }],
        "items": [{
            "id": "i1",
            "folderId": "f1",
            "type": 1,
            "name": "Bitwarden Migrated Login",
            "login": {
                "username": "migrated@example.com",
                "password": "SuperSecretMigrated!99",
                "uris": [{ "uri": "https://migrated.example.com" }]
            }
        }]
    }"#;
    let initial_count = rt.state.unlocked().map_or(0, |u| u.items.len());
    rt.update(|s, tx| {
        if let Some(u) = s.unlocked_mut() {
            let ie = &mut u.feature_views.import_export;
            ie.reset_import_wizard();
            ie.selected_import_format = ImportFormat::BitwardenJson;
            ie.source_file_name = Some("bw-unencrypted.json".to_owned());
            ie.source_bytes = Some(secret_bytes(bitwarden_json.to_vec()));
            ie.step = ImportWizardStep::Configure;
        }
        submit_import_preview(s, tx);
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state
            .unlocked()
            .map(|u| u.feature_views.import_export.step),
        Some(ImportWizardStep::Preview)
    );
    assert_eq!(
        rt.state.unlocked().and_then(|u| u
            .feature_views
            .import_export
            .preview
            .as_ref()
            .map(|p| p.total_items)),
        Some(1)
    );

    rt.update(submit_import_commit);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state
            .unlocked()
            .map(|u| u.feature_views.import_export.step),
        Some(ImportWizardStep::Complete)
    );
    assert_eq!(
        rt.state.unlocked().map(|u| u.items.len()),
        Some(initial_count + 1)
    );
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.feature_views.import_export.source_bytes.is_none()),
        "raw import source_bytes must be wiped immediately after commit"
    );

    // 3. Verify Debug redaction on FeatureViewsCommand & FeatureViewsEvent.
    let dbg_cmd = format!(
        "{:?}",
        FeatureViewsCommand::ExportVault {
            format: ExportFormat::KeePassKdbx4,
            dest_path: PathBuf::from("/tmp/out.kdbx"),
            password: Some(secret_string("TOP-SECRET-EXPORT-PASS".to_owned())),
        }
    );
    assert!(dbg_cmd.contains(REDACTED));
    assert!(!dbg_cmd.contains("TOP-SECRET-EXPORT-PASS"));

    let dbg_ev = format!(
        "{:?}",
        FeatureViewsEvent::SharedInviteCreated {
            invite_uri: secret_string("privatebase://share/v1/secret-token".to_owned()),
        }
    );
    assert!(dbg_ev.contains(REDACTED));
    assert!(!dbg_ev.contains("secret-token"));

    // 4. Locking via Cmd+L immediately drops & zeroizes ZeroizingVaultState + FeatureViewsState.
    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods::CMD,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.session.is_locked());
    assert!(drop_probe.upgrade().is_none());
}

#[test]
fn passkeys_view_displays_pq_and_classical_badges_filters_and_jumps_to_item() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    scene_views_passkeys(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let snap = rt.frame_snapshot(1.0 / 60.0);

    for key in [
        "passkeys/root",
        "passkeys/filter-bar",
        "passkeys/rp-filter-input",
        "passkeys/pq-only-switch",
        "passkeys/list",
        "passkeys/inspector-root",
        "passkeys/open-item-btn",
    ] {
        assert!(rt.find(key).is_some(), "missing Passkeys key {key:?}");
    }

    let joined = join_painted_texts(&snap);
    for expected in [
        "PQ · ML-DSA-65",
        "Classical · ES256",
        "BE=1",
        "BS=1",
        "PRF Enabled",
    ] {
        assert!(
            joined.contains(expected),
            "expected {expected:?} in Passkeys view, got: {joined:?}"
        );
    }

    // Enable PQ-only filter and verify classical ES256 passkey is hidden while ML-DSA remains.
    rt.click("passkeys/pq-only-switch");
    rt.settle_all();
    let pq_snap = rt.frame_snapshot(1.0 / 60.0);
    let pq_joined = join_painted_texts(&pq_snap);
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.feature_views.passkeys.pq_only_filter)
    );
    assert!(pq_joined.contains("PQ · ML-DSA-65"));
    assert!(
        !pq_joined.contains("Classical · ES256"),
        "PQ-only filter must exclude classical ES256 rows, got: {pq_joined:?}"
    );
    assert_clean_frame(&rt, size, "passkeys-pq-only");

    // Jump to the linked vault item from the Passkeys inspector.
    let expected_item_id = rt
        .state
        .unlocked()
        .and_then(|u| u.feature_views.passkeys.entries.first().map(|e| e.item_id))
        .expect("first passkey item_id");
    rt.click("passkeys/open-item-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.unlocked().map(|u| &u.nav), Some(&NavSection::All));
    assert_eq!(
        rt.state.unlocked().and_then(|u| u.selected_id),
        Some(expected_item_id)
    );
}
