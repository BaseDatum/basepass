// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop End-to-End Headless Rune & Local IPC/SSH Test Suite (Wave 5 — `W5-E2E-DESKTOP`, T34,
//! Seam W5-S6).
//!
//! Exercises full multi-step desktop user journeys under `App::strict_keys(true)` and
//! `assert_clean_frame` with zero duplicate sibling keys, zero layout overflows, zero continuous
//! animation at rest, and `poll() == false` at rest:
//! 1. Preservation & verification of all 26 named scenes in `state::SCENES` across Dark, Light,
//!    Dark Increased Contrast, and Light Increased Contrast modes.
//! 2. Lock -> rejected unlock shake -> unlock -> search/filter -> detail conceal/reveal ->
//!    concealed clipboard copy countdown -> `Cmd/Ctrl+L` and `PowerEvent::{WillSleep, ScreenLocked}`
//!    immediate `ZeroizingVaultState` drop & painted-text scrub.
//! 3. Quick Access overlay open -> query -> conceal check -> Escape dismiss & query wipe.
//! 4. Wave 4 v1 views end-to-end journey: Watchtower (offline audit + opt-in HIBP guard + jump),
//!    Shared Vaults (personal-vault isolation notice + RBAC + invite dialog Escape + `.pbevidence`),
//!    Import/Export (Bitwarden preview + account-restricted detection + encrypted commit +
//!    source-byte zeroization), and Passkeys (PQ `ML-DSA-65` vs classical filter + jump).
//! 5. Dynamic responsive viewport transitions (`1180x740` -> `820x1180` -> `390x844` -> `1180x740`)
//!    on a single live `Runtime<AppState>` verifying 0 duplicate keys, 0 overflows, `!rt.animating()`,
//!    and `poll() == false` at rest.
//! 6. Platform `#[cfg]` capability & shortcut assertions across macOS, Linux, and Windows.
//! 7. Desktop local X-Wing IPC (`IpcServerHandle` + `PairedCredentialFile`) + `IpcRequest::SshSign`
//!    + `arxiph-ssh` Git `SSHSIG` sign & verify round-trip (Ed25519 + RSA-3072 RFC 8332 rejecting
//!      legacy SHA-1 `ssh-rsa`, plus locked-vault fail-closed enforcement).

#![forbid(unsafe_code)]

use std::time::Duration;

use arxiph_app::desktop::{quick_access, security, shortcuts};
use arxiph_app::desktop_state::{
    CaptureProtectionSupport, DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT,
};
use arxiph_app::feature_views_state::{
    FeatureViewsCommand, ImportWizardStep, WatchtowerFilter, dispatch_feature_views_command,
    scene_views_import_export, scene_views_passkeys, scene_views_shared_vaults,
    scene_views_watchtower, submit_import_commit, submit_import_preview, submit_shared_invite,
};
use arxiph_app::responsive_state::{
    LayoutClass, MobilePane, PHONE_VIEWPORT_SIZE, TABLET_VIEWPORT_SIZE, layout_class,
};
use arxiph_app::state::{SCENES, ThemeOverride, demo_vault_state, large_vault_state};
use arxiph_app::worker::WorkerEvent;
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, NavSection, build_app, handle_power_event};
use arxiph_crypto::secret::{REDACTED, secret_bytes};
use arxiph_import::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ImportFormat};
use arxiph_platform::{PlatformKind, current_platform};
use arxiph_store::VaultRole;
use rune::{
    Color, Env, Key, KeyEvent, Mods, PaintCommand, PowerEvent, Runtime, Shortcut, ShortcutError,
    SnapshotFrame,
};

/// Deterministic PBKDF2-SHA256 Bitwarden password-protected encrypted JSON export
/// (password = `"e2e-bitwarden-export-pass-2026!"`).
const BITWARDEN_ENCRYPTED_JSON_FIXTURE: &[u8] = br#"{
  "encrypted": true,
  "passwordProtected": true,
  "salt": "c2FsdC1lMmUtYml0d2FyZGVu",
  "kdfIterations": 1000,
  "kdfType": 0,
  "encKeyValidation_DO_NOT_EDIT": "2.EREREREREREREREREREREQ==|FOpK6sho+qqOXdeYNjkBgTTfeF1oFxFqrgQcioVmnubJiHDbi91v22GkFRMBW0Xt|Um382wmkeqaa1ZIPJI2wn6qYbJzhWv9ul4tX9TDnrxg=",
  "data": "2.IiIiIiIiIiIiIiIiIiIiIg==|EBakfDBbp5HZH/YPc7KQTE6g+orvNGJ+LtLgW6VJUThJitAn6nqMhTCoXbUGrtSEm7nDfYOTKJwE+1VlcdDMpCH1ur0a8Nxr9wICOYkTT+9B94S7LEj5fBMSznPaeArrTMsKWLIbyL0aBg261lWiS5zLH4aZ1+MbEWy2Z9WqiNlbaAtmsmMdsR9uJUXeQXvklcn3Voy11sYmULffhhgDOFNyaiUOLEB//8ohkOxFMOsAckA4m9ViQUH2f1P0lAiXswXHmSYfO67GyjUAesHg5exwh3NH8kFc9SD35UV9b61jPANynKqiwHTsPGYg19WJ4f93QWZ36mR0Rrj9q5YN/xkdOkZANX8u3+9hg1Gn+Qevq5Nt6cWuShOgsNjwUyPSS8rE9lPg2MkcCgjWBtKD2LccKkwwo9f+TWRT/i9kcmWcU80ljKnfkiDS4xwkO1iG|8QuAgBjGKttzQtCmBeOPzL3di8rhA9CauWl6osn5bFo="
}"#;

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

/// Settle a headless `Runtime<AppState>` cleanly, including bounded incremental virtual-list
/// overscan fills on 10,000-row vaults.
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

/// Convert one linear sRGB channel `[0.0, 1.0]` to an 8-bit IEC 61966-2-1 sRGB byte.
fn linear_channel_to_srgb_u8(linear: f32) -> u8 {
    let clamped = linear.clamp(0.0, 1.0);
    let encoded = if clamped <= 0.003_130_8 {
        12.92 * clamped
    } else {
        1.055 * clamped.powf(1.0 / 2.4) - 0.055
    };
    (encoded.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Returns `true` when `color` matches the retired Carnelian `#c84b31` (`rgb(200, 75, 49)`)
/// accent within a ±2 sRGB quantization tolerance.
fn is_banned_carnelian(color: Color) -> bool {
    if color.a <= 0.01 {
        return false;
    }
    let r = linear_channel_to_srgb_u8(color.r);
    let g = linear_channel_to_srgb_u8(color.g);
    let b = linear_channel_to_srgb_u8(color.b);
    r.abs_diff(200) <= 2 && g.abs_diff(75) <= 2 && b.abs_diff(49) <= 2
}

/// Assert zero Carnelian (`#c84b31`) pixels/tokens appear anywhere in the painted frame snapshot.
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

/// Assert zero Rune duplicate-key warnings, non-empty mounted elements, zero window-edge
/// overflows, zero retired Carnelian colors, zero continuous animations at rest, and
/// `poll() == false` at rest.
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

#[test]
fn all_34_named_scenes_preserved_and_clean_across_all_4_contrast_modes() {
    let expected_scene_names = [
        // Wave 2 core (8)
        "lock-dark",
        "lock-update-ready",
        "lock-light",
        // Unlock reveal stage (4)
        "lock-passkey-pending",
        "lock-unlock-animating",
        "lock-unlock-animating-light",
        "lock-passkey-failed",
        "lock-faceid-cancelled",
        "settings-sync-no-vd",
        "settings-sync-vd-sign-in",
        "settings-sync-vd-connected",
        "settings-sync-scan",
        "settings-sync-scan-progress",
        "settings-sync-scan-sas",
        "settings-sync-scan-wrong-type",
        "settings-sync-lan-code",
        "onboarding-join-lan-code",
        "settings-sync-lan-limited",
        "settings-sync-relay-account",
        "settings-sync-relay-exempt",
        "settings-sync-no-devices",
        "settings-security-devices",
        "folders-name-dialog",
        "folders-name-dialog-duplicate",
        "folders-rename-dialog",
        "folders-menu",
        "folders-delete-confirm",
        "folders-delete-confirm-empty",
        "settings-sync-scan-camera",
        "settings-sync-scan-camera-denied",
        "settings-sync-scan-no-camera",
        "settings-about-update-downloading",
        "settings-about-update-ready",
        "workspace-dark",
        "workspace-light",
        "workspace-unstarred-dark",
        "workspace-unstarred-light",
        "workspace-contrast",
        "workspace-10k",
        "workspace-seats",
        "seats-grant-use-only",
        "seats-grant-reveal-local",
        "seats-grant-reveal-cloud",
        "workspace-audit",
        // Wave 3 views (6)
        "views-totp",
        "views-generator",
        "views-attachments",
        "views-sends",
        "views-sends-qr",
        "views-sends-create-off",
        "views-sends-create-on",
        "views-sends-create-disabled",
        "views-sends-create-vd-sign-in",
        "views-sends-create-vd-unavailable",
        "views-requests",
        // Desktop shell, local MCP & invite QR (7)
        "desktop-quick-access",
        "desktop-security",
        "desktop-ctap-prompt",
        "desktop-ipc-approval",
        "desktop-agent-requests",
        "settings-local-mcp",
        "settings-local-mcp-error",
        "settings-agents-proxy",
        "settings-agents-connect",
        "settings-agents-diff-preview",
        "agent-secret-approval",
        "workspace-audit-proxy",
        "sync-invite-qr",
        "sync-invite-animated",
        "sync-invite-progress",
        "sync-invite-sas",
        // Wave 4 & Wave 10 views (6) + Post-quantum exposure & CNSA 2.0 security views (7)
        "views-watchtower",
        "quantum-exposure-dark",
        "quantum-exposure-light",
        "quantum-exposure-empty-dark",
        "quantum-exposure-empty-light",
        "settings-security-cnsa-dark",
        "settings-security-cnsa-light",
        "settings-security-blocked-dark",
        "views-shared-vaults",
        "views-import-export",
        "views-passkeys",
        "views-travel-mode",
        "views-emergency-access",
        // Wave 4 responsive (4)
        "responsive-phone-list",
        "responsive-phone-detail",
        "responsive-phone-drawer",
        "responsive-tablet-split",
        // Wave 6 phone views (4)
        "responsive-phone-watchtower",
        "responsive-phone-import-export",
        "responsive-phone-audit",
        "responsive-phone-passkeys",
        // Wave 8 UI remediation views (4)
        "workspace-generator",
        "workspace-settings",
        "responsive-phone-generator",
        "responsive-phone-settings",
        // Guided onboarding & empty-workspace views (9)
        "onboarding-welcome",
        "onboarding-welcome-unreadable",
        "onboarding-choose",
        "onboarding-join",
        "onboarding-join-scanning",
        "onboarding-join-sas",
        "onboarding-join-failed",
        "onboarding-join-device-code",
        "onboarding-master-password",
        "onboarding-joined-syncing",
        "onboarding-joined-syncing-timeout",
        "onboarding-joined-enter-password",
        "onboarding-joined-enter-password-light",
        "onboarding-joined-create-password",
        "onboarding-joined-create-password-light",
        "first-sync",
        "first-sync-timeout",
        "onboarding-recovery-kit",
        "onboarding-biometrics",
        "onboarding-import",
        "onboarding-import-csv",
        "workspace-empty",
        "contacts-empty-signed-out",
        "contacts-list",
        "contacts-add-lookup",
        "contacts-add-in-person",
        "contacts-verify",
        "contacts-key-changed",
        "contacts-inbox",
        "contacts-inbox-empty",
        "contacts-share-item",
        "settings-account-signed-out",
        "settings-account-handle",
        "settings-account-claim",
        "onboarding-handle",
        "responsive-phone-contacts",
        "responsive-phone-contacts-inbox",
        "responsive-phone-contacts-verify",
        "responsive-phone-settings-account",
        "settings-account-synced-handle-signed-out",
        "settings-account-publishing",
        "settings-security-kit-elsewhere-dark",
        "settings-security-kit-elsewhere-light",
        "settings-security-kit-here",
        "settings-security-kit-confirmed",
        "responsive-phone-sends-created",
        "responsive-phone-sends-share-handle",
    ];

    let actual_names: Vec<&str> = SCENES.iter().map(|&(name, _)| name).collect();
    assert_eq!(
        actual_names.len(),
        143,
        "must preserve all 143 named scenes"
    );
    assert_eq!(actual_names, expected_scene_names);

    for &(scene_name, apply_scene) in SCENES {
        let viewport = if scene_name.starts_with("responsive-phone-") {
            PHONE_VIEWPORT_SIZE
        } else if scene_name == "responsive-tablet-split" {
            TABLET_VIEWPORT_SIZE
        } else {
            DEFAULT_WINDOW_SIZE
        };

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

            if scene_name == "workspace-10k" {
                let mounted_rows = rt
                    .elements()
                    .into_iter()
                    .filter(|e| {
                        e.key
                            .as_deref()
                            .is_some_and(|k| k.starts_with("list/item/"))
                    })
                    .count();
                assert!(
                    mounted_rows > 0 && mounted_rows <= 64,
                    "[{label}] 10k virtual list mounted {mounted_rows} rows (expected 1..=64)"
                );
            }
        }
    }
}

#[test]
fn desktop_e2e_lock_unlock_search_conceal_reveal_clipboard_and_zeroizing_lock() {
    let size = DEFAULT_WINDOW_SIZE;
    let demo_secret = "Faience-9482!Obsidian#77";

    // 1. Boot on Faience eclipse lock screen.
    let mut rt =
        build_app(AppState::new_locked("Personal")).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert!(rt.state.session.is_locked());
    assert!(rt.find("lock/password").is_some());
    assert!(rt.find("lock/unlock-btn").is_some());
    assert_clean_frame_at_rest(&mut rt, size, "e2e-lock-initial");

    // 2. Wrong password triggers damped rejection shake and settles cleanly back to rest.
    rt.update(|s, tx| {
        if let Some(locked) = s.locked_mut() {
            locked.password_edit.replace_text("wrong".to_owned());
        }
        s.submit_password_unlock(tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.session.is_locked());
    assert!(
        rt.state
            .locked()
            .and_then(|l| l.reject_shake_until)
            .is_some(),
        "wrong password must arm reject_shake_until"
    );
    rt.frame(0.35);
    settle_runtime(&mut rt);
    assert!(
        rt.state
            .locked()
            .and_then(|l| l.reject_shake_until)
            .is_none(),
        "rejection shake must settle cleanly"
    );
    assert_clean_frame_at_rest(&mut rt, size, "e2e-lock-after-reject");

    // 3. Valid master password unlocks workspace and populates drop_probe for zeroization checks.
    rt.update(|s, tx| {
        if let Some(locked) = s.locked_mut() {
            locked
                .password_edit
                .replace_text("correct-faience-passphrase".to_owned());
        }
        s.submit_password_unlock(tx);
    });
    rt.frame(1.0 / 60.0);
    settle_runtime(&mut rt);
    assert!(rt.state.session.is_unlocked());

    let drop_probe = rt
        .state
        .unlocked()
        .expect("unlocked after valid password")
        .drop_probe();
    assert!(drop_probe.upgrade().is_some());
    assert!(rt.find("workspace/split").is_some());
    assert!(rt.find("workspace/search").is_some());
    assert!(rt.find("detail/field/password").is_some());
    assert_clean_frame_at_rest(&mut rt, size, "e2e-unlocked-workspace");

    // 4. Search & filter narrows list and clears cleanly.
    let total_items = rt
        .state
        .unlocked()
        .expect("unlocked")
        .filtered_indices
        .len();
    assert!(total_items >= 3, "demo vault should contain multiple items");
    rt.update(|s, _tx| {
        if let Some(u) = s.unlocked_mut() {
            u.search_edit.replace_text("github".to_owned());
            u.recompute_filtered();
        }
    });
    rt.frame(1.0 / 60.0);
    settle_runtime(&mut rt);
    let filtered_count = rt
        .state
        .unlocked()
        .expect("unlocked")
        .filtered_indices
        .len();
    assert_eq!(filtered_count, 1, "searching 'github' must match 1 item");
    assert_clean_frame_at_rest(&mut rt, size, "e2e-search-filtered");

    rt.update(|s, _tx| {
        if let Some(u) = s.unlocked_mut() {
            u.search_edit.replace_text(String::new());
            u.recompute_filtered();
        }
    });
    rt.frame(1.0 / 60.0);
    settle_runtime(&mut rt);
    assert_eq!(
        rt.state
            .unlocked()
            .expect("unlocked")
            .filtered_indices
            .len(),
        total_items
    );

    // 5. Detail secret well stays concealed by default -> reveal paints plaintext.
    let concealed_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        painted_texts(&concealed_snap)
            .iter()
            .all(|t| !t.contains(demo_secret)),
        "password must stay concealed by default"
    );

    rt.update(|s, _tx| s.toggle_reveal_field("password"));
    let revealed_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        painted_texts(&revealed_snap)
            .join("")
            .contains("Faience-9482"),
        "revealed password must render syntax-colored plaintext"
    );

    // 6. Concealed clipboard copy starts countdown toast without painting raw secret, ticks 1 Hz,
    //    and clears on expiry.
    rt.update(|s, tx| {
        s.clock = 5.0;
        security::copy_secret_with_countdown(s, "GitHub password", demo_secret, 10, tx);
    });
    let copy_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(rt.find("desktop/clipboard-toast").is_some());
    assert!(
        painted_texts(&copy_snap)
            .iter()
            .all(|t| !t.contains("Faience-9482!Obsidian#77")),
        "raw password must never appear in clipboard toast"
    );

    let mut ticked = false;
    rt.update(|s, tx| {
        ticked = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            5.0,
            6.1,
            Some(Duration::from_secs(1)),
            tx,
        );
    });
    assert!(ticked, "whole-second countdown advance must tick toast");

    rt.update(|s, tx| {
        let expired = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            6.1,
            15.0,
            Some(Duration::from_secs(10)),
            tx,
        );
        assert!(expired, "clipboard countdown must expire at t=15.0");
    });
    assert!(rt.state.desktop.clipboard_countdown.is_none());

    // 7. Capture-phase Cmd/Ctrl+L locks immediately, drops ZeroizingVaultState, and scrubs secrets.
    rt.key(KeyEvent {
        key: Key::Text("l".to_owned()),
        mods: Mods::CMD,
    });
    let locked_snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(rt.state.session.is_locked());
    assert!(
        drop_probe.upgrade().is_none(),
        "Cmd/Ctrl+L must immediately drop and zeroize ZeroizingVaultState"
    );
    assert!(
        painted_texts(&locked_snap)
            .iter()
            .all(|t| !t.contains("Faience-9482")),
        "locked frame must scrub all previously revealed password text"
    );

    // 8. OS PowerEvent::WillSleep and PowerEvent::ScreenLocked also immediately drop & scrub.
    for power_ev in [PowerEvent::WillSleep, PowerEvent::ScreenLocked] {
        let fresh = demo_vault_state("Personal");
        let probe = fresh.drop_probe();
        let mut p_rt =
            build_app(AppState::new_unlocked(fresh)).headless_runtime(size, Env::new(true, 2.0));
        p_rt.frame(0.0);
        p_rt.update(|s, _tx| s.toggle_reveal_field("password"));
        let pre = p_rt.frame_snapshot(1.0 / 60.0);
        assert!(painted_texts(&pre).join("").contains("Faience-9482"));

        p_rt.update(|s, tx| handle_power_event(s, power_ev, tx));
        let post = p_rt.frame_snapshot(1.0 / 60.0);
        assert!(p_rt.state.session.is_locked());
        assert!(
            probe.upgrade().is_none(),
            "PowerEvent::{power_ev:?} must drop ZeroizingVaultState immediately"
        );
        assert!(
            painted_texts(&post)
                .iter()
                .all(|t| !t.contains("Faience-9482")),
            "PowerEvent::{power_ev:?} must scrub revealed secrets from painted text"
        );
    }
}

#[test]
fn desktop_e2e_quick_access_open_query_conceal_and_escape_dismiss() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut rt = build_app(AppState::new_unlocked(demo_vault_state("Personal")))
        .headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);

    // Open Quick Access and type query "prod".
    rt.update(|s, tx| {
        quick_access::open(s, tx);
        s.desktop
            .quick_access
            .query_edit
            .replace_text("prod".to_owned());
        quick_access::recompute_matches(s);
    });
    settle_runtime(&mut rt);
    let qa_snap = rt.frame_snapshot(1.0 / 60.0);

    assert!(rt.state.desktop.quick_access.open);
    assert!(rt.find("quick-access/overlay").is_some());
    assert_eq!(rt.state.desktop.quick_access.matched_indices.len(), 3);
    assert_clean_frame_at_rest(&mut rt, size, "e2e-quick-access-open");

    // Quick Access must never paint raw passwords or private keys.
    let qa_text = painted_texts(&qa_snap).join(" ");
    for secret in [
        "Faience-9482!Obsidian#77",
        "sk_live_7821",
        "OPENSSH PRIVATE KEY",
    ] {
        assert!(
            !qa_text.contains(secret),
            "Quick Access leaked secret fragment {secret:?}"
        );
    }

    // Escape closes Quick Access and wipes the query buffer immediately.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    settle_runtime(&mut rt);
    assert!(!rt.state.desktop.quick_access.open);
    assert!(rt.state.desktop.quick_access.query_edit.text.is_empty());
    assert!(rt.find("quick-access/overlay").is_none());
    assert_clean_frame_at_rest(&mut rt, size, "e2e-quick-access-dismissed");
}

#[test]
fn desktop_e2e_feature_views_watchtower_shared_vaults_import_export_and_passkeys() {
    let size = DEFAULT_WINDOW_SIZE;

    // 1. Watchtower: offline audit + opt-in HIBP guard + jump-to-item.
    {
        let mut state = AppState::default();
        scene_views_watchtower(&mut state);
        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        rt.frame(0.0);
        settle_runtime(&mut rt);
        let snap = rt.frame_snapshot(1.0 / 60.0);
        assert!(join_painted_texts(&snap).contains("Add-Padding: true"));
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-watchtower");

        // Fail-closed before opt-in.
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
                .is_some_and(|e| e.contains("Enable opt-in"))
        );

        // Opt-in toggle + Weak filter + jump-to-item.
        rt.click("watchtower/hibp-opt-in-switch");
        rt.click("watchtower/filter/weak");
        settle_runtime(&mut rt);
        assert_eq!(
            rt.state
                .unlocked()
                .map(|u| u.feature_views.watchtower.filter),
            Some(WatchtowerFilter::Weak)
        );
        let target_id = rt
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
            .expect("selected weak finding");
        rt.click("watchtower/inspector-open-item-btn");
        settle_runtime(&mut rt);
        assert_eq!(rt.state.unlocked().map(|u| &u.nav), Some(&NavSection::All));
        assert_eq!(
            rt.state.unlocked().and_then(|u| u.selected_id),
            Some(target_id)
        );
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-watchtower-jumped");
    }

    // 2. Shared Vaults: isolation notice + invite dialog Escape + invite redaction + .pbevidence.
    {
        let mut state = AppState::default();
        scene_views_shared_vaults(&mut state);
        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        rt.frame(0.0);
        settle_runtime(&mut rt);
        let snap = rt.frame_snapshot(1.0 / 60.0);
        let text = join_painted_texts(&snap);
        assert!(text.contains("Personal vault is never tenant-escrowed"));
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-shared-vaults");

        rt.click("shared-vaults/invite-btn");
        settle_runtime(&mut rt);
        assert!(rt.find("shared-vaults/invite-modal").is_some());
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-shared-invite-modal");

        rt.key(KeyEvent {
            key: Key::Escape,
            mods: Mods::NONE,
        });
        settle_runtime(&mut rt);
        assert!(
            rt.state
                .unlocked()
                .is_some_and(|u| !u.feature_views.shared_vaults.invite_modal_open)
        );

        rt.update(|s, tx| {
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.shared_vaults.invite_modal_open = true;
                u.feature_views
                    .shared_vaults
                    .invite_label_edit
                    .replace_text("Sam — SRE");
                u.feature_views.shared_vaults.invite_role = VaultRole::Editor;
            }
            submit_shared_invite(s, tx);
        });
        settle_runtime(&mut rt);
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

        rt.click("shared-vaults/export-evidence-btn");
        settle_runtime(&mut rt);
        assert!(rt.state.unlocked().is_some_and(|u| {
            u.feature_views
                .shared_vaults
                .last_evidence_report
                .as_ref()
                .is_some_and(|r| r.verified_offline)
        }));
    }

    // 3. Import/Export: account-restricted Bitwarden detection + encrypted Bitwarden preview,
    //    commit, and source-byte & password zeroization.
    {
        let mut state = AppState::default();
        scene_views_import_export(&mut state);
        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        rt.frame(0.0);
        settle_runtime(&mut rt);
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-import-export");

        // 3a. Account-restricted Bitwarden JSON surfaces exact guidance.
        let restricted = br#"{
            "encrypted": true,
            "passwordProtected": false,
            "encKeyValidation_DO_NOT_EDIT": "2.a|b|c"
        }"#;
        rt.update(|s, tx| {
            if let Some(u) = s.unlocked_mut() {
                let ie = &mut u.feature_views.import_export;
                ie.reset_import_wizard();
                ie.selected_import_format = ImportFormat::BitwardenEncryptedJson;
                ie.source_file_name = Some("restricted.json".to_owned());
                ie.source_bytes = Some(secret_bytes(restricted.to_vec()));
                ie.step = ImportWizardStep::Configure;
            }
            submit_import_preview(s, tx);
        });
        settle_runtime(&mut rt);
        assert_eq!(
            rt.state.unlocked().and_then(|u| u
                .feature_views
                .import_export
                .error_message
                .as_deref()),
            Some(BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE)
        );

        // 3b. Password-protected Bitwarden encrypted JSON preview -> commit -> bytes zeroized.
        let initial_items = rt.state.unlocked().expect("unlocked").items.len();
        rt.update(|s, tx| {
            if let Some(u) = s.unlocked_mut() {
                let ie = &mut u.feature_views.import_export;
                ie.reset_import_wizard();
                ie.selected_import_format = ImportFormat::BitwardenEncryptedJson;
                ie.source_file_name = Some("bw-encrypted.json".to_owned());
                ie.source_bytes = Some(secret_bytes(BITWARDEN_ENCRYPTED_JSON_FIXTURE.to_vec()));
                ie.import_password_edit
                    .replace_text("e2e-bitwarden-export-pass-2026!".to_owned());
                ie.step = ImportWizardStep::Configure;
            }
            submit_import_preview(s, tx);
        });
        settle_runtime(&mut rt);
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
        settle_runtime(&mut rt);
        assert_eq!(
            rt.state
                .unlocked()
                .map(|u| u.feature_views.import_export.step),
            Some(ImportWizardStep::Complete)
        );
        assert_eq!(
            rt.state.unlocked().map(|u| u.items.len()),
            Some(initial_items + 1)
        );
        assert!(rt.state.unlocked().is_some_and(|u| {
            u.feature_views.import_export.source_bytes.is_none()
                && u.feature_views
                    .import_export
                    .import_password_edit
                    .text
                    .is_empty()
        }));
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-import-complete");
    }

    // 4. Passkeys: PQ ML-DSA-65 vs classical ES256 filter & jump.
    {
        let mut state = AppState::default();
        scene_views_passkeys(&mut state);
        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        rt.frame(0.0);
        settle_runtime(&mut rt);
        let all_snap = rt.frame_snapshot(1.0 / 60.0);
        let all_text = join_painted_texts(&all_snap);
        assert!(all_text.contains("PQ · ML-DSA-65"));
        assert!(all_text.contains("Classical · ES256"));
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-passkeys-all");

        rt.click("passkeys/pq-only-switch");
        settle_runtime(&mut rt);
        let pq_snap = rt.frame_snapshot(1.0 / 60.0);
        let pq_text = join_painted_texts(&pq_snap);
        assert!(pq_text.contains("PQ · ML-DSA-65"));
        assert!(!pq_text.contains("Classical · ES256"));
        assert_clean_frame_at_rest(&mut rt, size, "e2e-w4-passkeys-pq-only");
    }
}

#[test]
fn desktop_e2e_dynamic_responsive_viewport_transitions_and_10k_bounds() {
    // Transition a single live Runtime across Desktop -> Tablet -> Phone -> Desktop.
    let mut rt = build_app(AppState::new_unlocked(demo_vault_state("Personal")))
        .headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);

    // 1. Desktop (1180x740 — Expanded 3-pane split).
    assert_eq!(layout_class(DEFAULT_WINDOW_SIZE.0), LayoutClass::Expanded);
    assert!(rt.find("workspace/split").is_some());
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "e2e-resp-desktop-1");

    // 2. Tablet (820x1180 — Medium 2-pane split).
    rt.set_viewport(TABLET_VIEWPORT_SIZE, 2.0);
    rt.set_safe_area([0.0; 4]);
    settle_runtime(&mut rt);
    assert_eq!(layout_class(TABLET_VIEWPORT_SIZE.0), LayoutClass::Medium);
    assert!(rt.find("workspace/split").is_none());
    assert!(rt.find("responsive/tablet-split").is_some());
    assert_clean_frame_at_rest(&mut rt, TABLET_VIEWPORT_SIZE, "e2e-resp-tablet");

    // 3. Phone (390x844 — Compact single-pane push stack with safe-area insets).
    rt.set_viewport(PHONE_VIEWPORT_SIZE, 2.0);
    rt.set_safe_area([59.0, 0.0, 34.0, 0.0]);
    settle_runtime(&mut rt);
    assert_eq!(layout_class(PHONE_VIEWPORT_SIZE.0), LayoutClass::Compact);
    assert!(rt.find("workspace/split").is_none());
    assert!(rt.find("responsive/phone-topbar").is_some());
    assert!(rt.find("responsive/bottom-tabs").is_some());
    assert_eq!(rt.state.responsive.mobile_pane, MobilePane::List);
    assert_clean_frame_at_rest(&mut rt, PHONE_VIEWPORT_SIZE, "e2e-resp-phone");

    // 4. Back to Desktop (1180x740).
    rt.set_viewport(DEFAULT_WINDOW_SIZE, 2.0);
    rt.set_safe_area([0.0; 4]);
    settle_runtime(&mut rt);
    assert!(rt.find("workspace/split").is_some());
    assert_clean_frame_at_rest(&mut rt, DEFAULT_WINDOW_SIZE, "e2e-resp-desktop-2");

    // 5. Verify 10,000-item virtual list stays bounded when resizing Desktop -> Phone.
    let mut rt_10k = build_app(AppState::new_unlocked(large_vault_state(10_000)))
        .headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt_10k.frame(0.0);
    settle_runtime(&mut rt_10k);
    assert_clean_frame_at_rest(&mut rt_10k, DEFAULT_WINDOW_SIZE, "e2e-10k-desktop");

    rt_10k.set_viewport(PHONE_VIEWPORT_SIZE, 2.0);
    settle_runtime(&mut rt_10k);
    let mounted_phone_rows = rt_10k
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
    assert!(
        mounted_phone_rows > 0 && mounted_phone_rows <= 64,
        "10k phone virtual list mounted {mounted_phone_rows} rows (expected 1..=64)"
    );
    assert_clean_frame_at_rest(&mut rt_10k, PHONE_VIEWPORT_SIZE, "e2e-10k-phone");
}

#[test]
fn desktop_platform_cfg_capabilities_chrome_and_shortcuts() {
    // Cross-platform accelerator normalization and conflict validation.
    assert_eq!(
        shortcuts::to_rune_accelerator(DEFAULT_QUICK_ACCESS_SHORTCUT),
        "mod+shift+space"
    );
    assert_eq!(
        shortcuts::to_rune_accelerator(DEFAULT_LOCK_SHORTCUT),
        "mod+shift+l"
    );
    let qa = shortcuts::parse_accelerator(DEFAULT_QUICK_ACCESS_SHORTCUT)
        .expect("quick access shortcut parses");
    let lock = shortcuts::parse_accelerator(DEFAULT_LOCK_SHORTCUT).expect("lock shortcut parses");
    assert_ne!(qa, lock);
    assert_eq!(
        shortcuts::validate_shortcut_change(DEFAULT_LOCK_SHORTCUT, Some(&lock)),
        Err(ShortcutError::Conflict)
    );
    let bare: Shortcut = "space".parse().expect("bare space parses");
    assert!(shortcuts::validate_shortcut_change(DEFAULT_LOCK_SHORTCUT, Some(&bare)).is_err());
    assert_eq!(shortcuts::build_native_menu_items().len(), 6);
    assert!(Mods::CMD.primary());

    let chrome = shortcuts::desktop_chrome();
    let capture = CaptureProtectionSupport::current_platform();

    #[cfg(target_os = "macos")]
    {
        assert_eq!(current_platform(), PlatformKind::MacOs);
        assert!(chrome.full_size_content);
        assert!(chrome.traffic_lights.is_some());
        assert!(chrome.drag_regions);
        assert_eq!(capture, CaptureProtectionSupport::Supported);
    }

    #[cfg(target_os = "linux")]
    {
        assert_eq!(current_platform(), PlatformKind::Linux);
        assert!(!chrome.full_size_content);
        assert!(chrome.traffic_lights.is_none());
        assert!(!chrome.drag_regions);
        assert_eq!(capture, CaptureProtectionSupport::UnsupportedLinux);
    }

    #[cfg(target_os = "windows")]
    {
        assert_eq!(current_platform(), PlatformKind::Windows);
        assert!(!chrome.full_size_content);
        assert!(chrome.traffic_lights.is_none());
        assert!(!chrome.drag_regions);
        assert_eq!(capture, CaptureProtectionSupport::Supported);
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (chrome, capture, current_platform(), PlatformKind::Other);
    }
}

#[cfg(any(unix, windows))]
mod desktop_ipc_ssh_e2e {
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use arxiph_app::desktop::ipc_server::{IpcApprovalBridge, IpcServerHandle};
    use arxiph_app::desktop_state::{DesktopEvent, IpcApprovalPrompt};
    use arxiph_app::worker::{WorkerEvent, WorkerInbox};
    use arxiph_core::ItemType;
    use arxiph_core::ids::ItemId;
    use arxiph_core::item::{
        ItemContent, ItemMetadata, ItemPayload, SshKeyItem, SshKeyType, VaultItem,
    };
    use arxiph_crypto::secret::SecretString;
    use arxiph_ipc::{IpcErrorCode, IpcRequest, IpcResponse, PROTOCOL_VERSION};
    use arxiph_platform::ipc::{
        AuthenticatedClientChannel, CLI_PAIRING_FILENAME, IpcConnection, IpcEndpoint,
        PairedCredentialFile, pair_client_over_connection,
    };
    use arxiph_ssh::ssh_agent_lib::proto::signature as agent_sig_flags;
    use arxiph_ssh::ssh_key::rand_core::UnwrapErr;
    use arxiph_ssh::ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
    use arxiph_ssh::{
        GIT_SSHSIG_NAMESPACE, SSHSIG_MAGIC_PREAMBLE, compute_ssh_fingerprint, sign_git_sshsig,
        sign_ssh_payload, verify_git_sshsig,
    };
    use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultStore as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use getrandom::SysRng;

    /// Non-secret RSA-3072 OpenSSH test vector from RustCrypto `ssh-key` (`user@example.com`).
    const TEST_RSA_3072_PRIVATE_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEApo5HjJvJNyZDa39enm+aRuG3O+wejLd1TeLGpbbEVfLwEqclmvz5
QYHWnpXTmjSeTStIKlNysolDcx23XHPOe9nuyFAQyUv65WlgEYki+GqLNlWzV9JOemec2K
fZv26uZvf5pW/j0JDQYyIYpoKWDYqtk8AYmHgOrS2+/XD7RwNHF+QS5P2uaFKS7IkeJCP3
/kPfL1QymrCl11YeWC5C6G667gwenq9gPXznCFBdDuCQkS4fw3NetYBN30K2EzEHp26aWc
38a2X0PGMCz7yo56pvl0V/qW07Wibo9BIE0s1CvhGcaEsPAjcImaca48HnEzFUPMP7K0Jo
eAARrk6pNMD/B3CO4YPn6Qb+5Ino4eV/znocbfj7rvObvRlV29WtGr/74Sb1AgXLiErwgP
89cFSdMXS4W9f2Ykw3U88jW2UNDkIo8yvntUpZDYaft3hlWbt6TWb506acCF798IOpFdR6
HZFhoIdWsmOwbnOdmfKJA2KryWreQszo+TmkDa/5AAAFiD9lruM/Za7jAAAAB3NzaC1yc2
EAAAGBAKaOR4ybyTcmQ2t/Xp5vmkbhtzvsHoy3dU3ixqW2xFXy8BKnJZr8+UGB1p6V05o0
nk0rSCpTcrKJQ3Mdt1xzznvZ7shQEMlL+uVpYBGJIvhqizZVs1fSTnpnnNin2b9urmb3+a
Vv49CQ0GMiGKaClg2KrZPAGJh4Dq0tvv1w+0cDRxfkEuT9rmhSkuyJHiQj9/5D3y9UMpqw
pddWHlguQuhuuu4MHp6vYD185whQXQ7gkJEuH8NzXrWATd9CthMxB6dumlnN/Gtl9DxjAs
+8qOeqb5dFf6ltO1om6PQSBNLNQr4RnGhLDwI3CJmnGuPB5xMxVDzD+ytCaHgAEa5OqTTA
/wdwjuGD5+kG/uSJ6OHlf856HG34+67zm70ZVdvVrRq/++Em9QIFy4hK8ID/PXBUnTF0uF
vX9mJMN1PPI1tlDQ5CKPMr57VKWQ2Gn7d4ZVm7ek1m+dOmnAhe/fCDqRXUeh2RYaCHVrJj
sG5znZnyiQNiq8lq3kLM6Pk5pA2v+QAAAAMBAAEAAAGAa2MLEMaVCsDZ8WJzEDYmw5LewH
zyCYpz0J7ps4jOuBfl4DDy1yZKU4kyZpd1klRgyKKiad/Z8PD9kyhSxAJK3KHcCj1NRWx+
vRGfBk9kQ8T2Mzc4ZeRMAzHw9+PpSjtDqVIzHQ6yVRQ5t+ERAbLqqpqCZeQSN6QY2mHHZc
NF0Dh1yxqbcBd8Lvkmj+msjGLAj6kVKn/gDMrecqOs9vAE5bYXQkqAJ5ItvBdfIoYmKeRy
cZjKlAs7wkySaOOrX15ZZbg4fhRwZ5s+poCWX4FZPLFBMQ1MQVaeJbN2otxO2S+RSbdelw
6CJHMJRswg81H4EVsbv8uzj2vQbGIEcrdtZB01gCre8VIgq5sqV+NZGP4n4TgRnMpWqYzP
PA/Gg6GfJyGodm7N2cV2d2YmVvPT4FMl8/s3MmYj277GOz2YSDCy3Se+u2vS7VNF3/8Y3x
gGrevO2phFgElokwaBrD5SMTjFIWyxNZl+PhQ6eBasw9h0HqzsfhX1PaDwgQaRcI2dAAAA
wFRAWqZjrp4IADWnEAL0w1HX0ALDUgByXm3A/22QGjBLEDouoBZQeZbTGTWLW+pP60CY9T
BSjxK5jFDH3fyF/Er5JXuvmqcjXN9GdzSbd+UqQKXi9EEi0YzkCUGRTpkWnEi3CImNKYaW
VmB7fi62NUHgu9Vo5Pd0vsMTfQKlkcjHey4Yjdb3Lu9c/xknzeVzpMoNQ8K2xqlXIURRIu
HPaqXwW2XLnIYST595+inwXj8G87g+3KmUH1cWUOD7RoquTAAAAMEA0R564khkDTsgKTaR
iGVEzf4HeamqtWyPlia/HmZIv9mIvbCsfRGnPjQFYzbUrTkA/3GE7kBLhLrrEaKjAvmC2U
7vt1cDDsbXfZEV6u+Aq1dJoPW1kLKZ/96U+ZMN7bqyrzMwlbCKUEubMPERLc5R837QDQQz
Q9Qg0uL7iL1/iBt8iZDki5P9HShPzIwcB/vvwE0CklsvFZqan1Zwc+HJT9xuRy9IljvhbF
xUU4Vq0r95FuQsNudaUBiRDY2tA41zAAAAwQDL5Q5+zfXiyG52ypS+iwwFsJBB0rzd7rRn
LnEg6syDgOXWt3yFWDxQj47o1VfKvLbfroxyOF8PaTRevBWl3+yUnAdw0C15Rd01klYtpz
iGYuBTxUVNJpDeKmPMVV4aAQ4toK4wfRwR+FKpx1aOAvk9SbKo+Se3mUOykgytMhqiCEEJ
0TbQhcHQXDn0w2z4n9w8ZqdV5j9EbhYwKxNZlADwqDMhoua5FT3wLwPeMY6gkDkoKFPyAR
4JBdEVdmfK8eMAAAAQdXNlckBleGFtcGxlLmNvbQECAw==
-----END OPENSSH PRIVATE KEY-----";

    const TEST_RSA_3072_PUBLIC_KEY: &str = "\
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCmjkeMm8k3JkNrf16eb5pG4bc77B6Mt3VN4saltsRV8vASpyWa/PlBgdaeldOaNJ5NK0gqU3KyiUNzHbdcc8572e7IUBDJS/rlaWARiSL4aos2VbNX0k56Z5zYp9m/bq5m9/mlb+PQkNBjIhimgpYNiq2TwBiYeA6tLb79cPtHA0cX5BLk/a5oUpLsiR4kI/f+Q98vVDKasKXXVh5YLkLobrruDB6er2A9fOcIUF0O4JCRLh/Dc161gE3fQrYTMQenbppZzfxrZfQ8YwLPvKjnqm+XRX+pbTtaJuj0EgTSzUK+EZxoSw8CNwiZpxrjwecTMVQ8w/srQmh4ABGuTqk0wP8HcI7hg+fpBv7kiejh5X/Oehxt+Puu85u9GVXb1a0av/vhJvUCBcuISvCA/z1wVJ0xdLhb1/ZiTDdTzyNbZQ0OQijzK+e1SlkNhp+3eGVZu3pNZvnTppwIXv3wg6kV1HodkWGgh1ayY7Buc52Z8okDYqvJat5CzOj5OaQNr/k= user@example.com";

    fn temp_ipc_endpoint(dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
        #[cfg(unix)]
        {
            IpcEndpoint::UnixPath(dir.path().join(name))
        }
        #[cfg(windows)]
        {
            let slug = name.trim_end_matches(".sock");
            IpcEndpoint::NamedPipe(format!("arxiph-e2e-w5-{slug}-{}", std::process::id()))
        }
    }

    async fn wait_for_ipc_prompt(inbox: &WorkerInbox) -> IpcApprovalPrompt {
        let mut events = Vec::new();
        for _ in 0..150 {
            events.clear();
            if inbox.drain_into(&mut events) {
                for ev in events.drain(..) {
                    if let WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(prompt)) = ev {
                        return prompt;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for IpcApprovalRequested");
    }

    fn build_git_sshsig_wire_payload() -> Vec<u8> {
        fn push_ssh_str(buf: &mut Vec<u8>, data: &[u8]) {
            let len = u32::try_from(data.len()).expect("ssh string len fits u32");
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(data);
        }
        let mut out = Vec::new();
        out.extend_from_slice(SSHSIG_MAGIC_PREAMBLE);
        push_ssh_str(&mut out, GIT_SSHSIG_NAMESPACE.as_bytes());
        push_ssh_str(&mut out, b"");
        push_ssh_str(&mut out, b"sha512");
        push_ssh_str(&mut out, &[0xCD; 64]);
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn desktop_e2e_xwing_ipc_ssh_sign_git_sshsig_and_rsa_sha1_rejection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("desktop-ssh-e2e.db");
        let pb_opts = privatebase::Options::new()
            .keystore(privatebase::QuickstartKeystore::InMemoryTest)
            .lan_discovery(false)
            .network_enabled(false)
            .ephemeral(true);
        let vault = Arc::new(
            ArxiphVault::open(
                &db_path,
                VaultOpenOptions::new("Desktop SSH E2E")
                    .with_lock_config(privatebase::LockConfig::off())
                    .with_privatebase_options(pb_opts),
            )
            .await
            .expect("open vault"),
        );

        // 1. Seed an Ed25519 SSH key and an RSA-3072 SSH key inside the vault.
        let ed_priv =
            PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519 keygen");
        let ed_pub = ed_priv.public_key().to_openssh().expect("ed25519 pub");
        let ed_fp = ed_priv.fingerprint(HashAlg::Sha256).to_string();
        let ed_pem = ed_priv
            .to_openssh(LineEnding::LF)
            .expect("ed25519 pem")
            .to_string();
        let ed_ssh = SshKeyItem {
            private_key: SecretString::from(ed_pem),
            public_key: ed_pub.clone(),
            fingerprint: ed_fp.clone(),
            key_type: Some(SshKeyType::Ed25519),
            passphrase: None,
            comment: Some("e2e@basedatum.dev".to_owned()),
        };
        let ed_id = ItemId::new_v7(1_798_588_800_000, [0x51; 10]);
        let mut ed_item = VaultItem::new(
            ItemMetadata::new(
                ed_id,
                vault.vault_id(),
                ItemType::SshKey,
                "Desktop Ed25519 Key",
                1_798_588_800_000,
            ),
            ItemPayload::new(ItemContent::SshKey(ed_ssh.clone())),
        )
        .expect("ed item");
        ed_item.sync_metadata_from_payload();
        vault
            .put_item(&ed_item, 1_798_588_800_000)
            .await
            .expect("put ed item");

        let rsa_fp = compute_ssh_fingerprint(TEST_RSA_3072_PUBLIC_KEY).expect("rsa fp");
        let rsa_ssh = SshKeyItem {
            private_key: SecretString::from(TEST_RSA_3072_PRIVATE_KEY),
            public_key: TEST_RSA_3072_PUBLIC_KEY.to_owned(),
            fingerprint: rsa_fp.clone(),
            key_type: Some(SshKeyType::Rsa),
            passphrase: None,
            comment: Some("rsa-e2e@basedatum.dev".to_owned()),
        };
        let rsa_id = ItemId::new_v7(1_798_588_800_001, [0x52; 10]);
        let mut rsa_item = VaultItem::new(
            ItemMetadata::new(
                rsa_id,
                vault.vault_id(),
                ItemType::SshKey,
                "Desktop RSA-3072 Key",
                1_798_588_800_001,
            ),
            ItemPayload::new(ItemContent::SshKey(rsa_ssh.clone())),
        )
        .expect("rsa item");
        rsa_item.sync_metadata_from_payload();
        vault
            .put_item(&rsa_item, 1_798_588_800_001)
            .await
            .expect("put rsa item");

        // 2. Direct `arxiph-ssh` Git SSHSIG sign & verify round-trip (Ed25519 + RSA-3072) and
        //    RFC 8332 verification proving legacy SHA-1 `ssh-rsa` is never emitted.
        let commit_msg = concat!(
            "tree 4b825dc\n",
            "author Alice <alice@basedatum.dev> 1798588800 +0000\n\n",
            "feat: w5 e2e\n",
        )
        .as_bytes();
        let ed_armor = sign_git_sshsig(&ed_ssh, commit_msg).expect("sign ed25519 git sshsig");
        verify_git_sshsig(&ed_pub, &ed_armor, commit_msg).expect("verify ed25519 git sshsig");
        assert!(verify_git_sshsig(&ed_pub, &ed_armor, b"tampered commit").is_err());

        let rsa_armor = sign_git_sshsig(&rsa_ssh, commit_msg).expect("sign rsa git sshsig");
        verify_git_sshsig(TEST_RSA_3072_PUBLIC_KEY, &rsa_armor, commit_msg)
            .expect("verify rsa git sshsig");
        assert!(verify_git_sshsig(&ed_pub, &rsa_armor, commit_msg).is_err());

        let rsa_default = sign_ssh_payload(&rsa_ssh, commit_msg, 0).expect("rsa default sign");
        assert_eq!(
            rsa_default.algorithm, "rsa-sha2-512",
            "flags=0 must upgrade to rsa-sha2-512 and never emit legacy SHA-1 ssh-rsa"
        );
        let rsa_256 = sign_ssh_payload(&rsa_ssh, commit_msg, agent_sig_flags::RSA_SHA2_256)
            .expect("rsa-sha2-256 sign");
        assert_eq!(rsa_256.algorithm, "rsa-sha2-256");

        // 3. Start local X-Wing desktop IPC server initially LOCKED (`None`), pair client, persist
        //    credentials with `PairedCredentialFile`, and verify locked-vault fail-closed SshSign.
        let vault_slot: Arc<RwLock<Option<Arc<ArxiphVault>>>> = Arc::new(RwLock::new(None));
        let inbox = WorkerInbox::new();
        let approvals = Arc::new(IpcApprovalBridge::new());
        let ep = temp_ipc_endpoint(&dir, "w5-ssh-ipc.sock");

        let mut server = IpcServerHandle::start(
            Some(ep.clone()),
            Arc::clone(&vault_slot),
            inbox.clone(),
            Arc::clone(&approvals),
        )
        .expect("start desktop IPC server");

        let creds = {
            let inbox_c = inbox.clone();
            let approvals_c = Arc::clone(&approvals);
            let resolver = tokio::spawn(async move {
                let prompt = wait_for_ipc_prompt(&inbox_c).await;
                let sas = prompt.sas_code.expect("pairing SAS");
                assert!(approvals_c.resolve(prompt.request_id, true));
                sas
            });

            let mut conn = IpcConnection::connect(&ep).await.expect("connect");
            let mut client_sas = String::new();
            let creds = pair_client_over_connection(&mut conn, "arx CLI (W5 E2E)", |code| {
                client_sas = code.formatted();
            })
            .await
            .expect("pair client");
            let server_sas = resolver.await.expect("resolver");
            assert_eq!(client_sas, server_sas);
            creds
        };

        let cred_file = PairedCredentialFile::new(dir.path().join(CLI_PAIRING_FILENAME));
        cred_file.save(&creds).expect("persist paired creds");
        let reloaded = cred_file
            .load()
            .expect("load paired creds")
            .expect("creds present");

        let mut client = AuthenticatedClientChannel::connect(&ep, &reloaded)
            .await
            .expect("connect authenticated");
        let pong = client.request(1, &IpcRequest::Ping).await.expect("ping");
        assert!(matches!(
            pong.payload,
            IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION
            }
        ));

        let git_payload_b64 = STANDARD_NO_PAD.encode(build_git_sshsig_wire_payload());

        // 3a. Locked vault fails closed with VaultLocked before prompting.
        let locked_sign = client
            .request(
                2,
                &IpcRequest::SshSign {
                    vault_id: vault.vault_id().as_uuid(),
                    item_id: ed_id.as_uuid(),
                    key_fingerprint: ed_fp,
                    data_b64: git_payload_b64.clone(),
                    flags: 0,
                    reason: Some("git commit (locked)".into()),
                },
            )
            .await
            .expect("locked ssh sign response");
        assert!(matches!(
            locked_sign.payload,
            IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                ..
            }
        ));

        // 3b. Unlock vault -> approved RSA SshSign with flags=0 returns rsa-sha2-512 (never SHA-1).
        *vault_slot.write().expect("write vault slot") = Some(Arc::clone(&vault));
        {
            let inbox_ok = inbox.clone();
            let approvals_ok = Arc::clone(&approvals);
            let resolver = tokio::spawn(async move {
                let prompt = wait_for_ipc_prompt(&inbox_ok).await;
                assert!(prompt.action_summary.contains("Git commit/tag signing"));
                assert!(approvals_ok.resolve(prompt.request_id, true));
            });
            let signed = client
                .request(
                    3,
                    &IpcRequest::SshSign {
                        vault_id: vault.vault_id().as_uuid(),
                        item_id: rsa_id.as_uuid(),
                        key_fingerprint: rsa_fp,
                        data_b64: git_payload_b64,
                        flags: 0,
                        reason: Some("Sign Wave 5 release".into()),
                    },
                )
                .await
                .expect("rsa ssh sign response");
            resolver.await.expect("resolver");

            match signed.payload {
                IpcResponse::SshSigned {
                    algorithm,
                    signature_b64,
                } => {
                    assert_eq!(algorithm, "rsa-sha2-512");
                    assert_ne!(algorithm, "ssh-rsa");
                    let raw_sig = STANDARD_NO_PAD
                        .decode(&signature_b64)
                        .or_else(|_| STANDARD.decode(&signature_b64))
                        .expect("valid base64 signature");
                    assert!(!raw_sig.is_empty());
                    assert!(!signature_b64.contains("OPENSSH PRIVATE KEY"));
                }
                other => panic!("expected SshSigned, got {other:?}"),
            }
        }

        client.close();
        server.stop(&inbox);
    }
}

#[test]
fn all_30_named_scenes_clean_at_2x_text_scale() {
    for &(scene_name, apply_scene) in SCENES {
        let viewport = if scene_name.starts_with("responsive-phone-") {
            PHONE_VIEWPORT_SIZE
        } else if scene_name == "responsive-tablet-split" {
            TABLET_VIEWPORT_SIZE
        } else {
            DEFAULT_WINDOW_SIZE
        };

        let mut state = AppState::default();
        apply_scene(&mut state);
        state.set_theme_override(Some(ThemeOverride {
            dark: true,
            increased_contrast: false,
        }));

        let mut rt = build_app(state).headless_runtime(viewport, Env::new(true, 2.0));
        rt.set_system_dark(true);
        rt.set_system_increased_contrast(false);
        rt.set_system_text_scale(2.0);
        rt.frame(0.0);
        settle_runtime(&mut rt);

        let label = format!("{scene_name}-text-scale-2x");
        assert_clean_frame_at_rest(&mut rt, viewport, &label);
    }
}

#[test]
fn desktop_e2e_passkey_prf_e2006_error_banner_and_master_password_fallback() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut rt =
        build_app(AppState::new_locked("Personal")).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    settle_runtime(&mut rt);
    assert!(rt.state.session.is_locked());

    // Simulate a passkey PRF unlock failure returning Private Base E2006 (all-zero or mismatched
    // PRF output). The lock screen must remain locked, surface the non-secret E2006 banner with
    // master-password fallback guidance, and settle cleanly back to rest.
    let e2006_message = "Passkey unlock failed: authenticator returned an invalid, all-zero, or \
        mismatched PRF output (E2006). Try another passkey or unlock with your master password."
        .to_owned();
    rt.update(|s, tx| {
        s.inbox.push(WorkerEvent::UnlockRejected {
            message: e2006_message.clone(),
            rate_limited: false,
        });
        let now = s.clock;
        assert!(s.poll(now, tx), "poll() must consume UnlockRejected event");
    });

    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.session.is_locked(),
        "vault must remain locked on E2006"
    );
    assert!(
        rt.state
            .locked()
            .and_then(|l| l.reject_shake_until)
            .is_some(),
        "E2006 rejection must trigger the lock-screen reject shake"
    );

    rt.frame(0.6);
    settle_runtime(&mut rt);
    assert_clean_frame_at_rest(&mut rt, size, "passkey-prf-e2006-banner");

    let snap = rt.frame_snapshot(0.0);
    let rendered = join_painted_texts(&snap);
    assert!(
        rendered.contains("E2006"),
        "lock screen must display E2006 error code, got: {rendered}"
    );
    assert!(
        rendered.to_ascii_lowercase().contains("master password"),
        "E2006 banner must guide the user to master password fallback, got: {rendered}"
    );

    // Master-password fallback unlocks cleanly and removes the lock-screen error state.
    rt.update(|s, tx| {
        if let Some(locked) = s.locked_mut() {
            locked
                .password_edit
                .replace_text("correct-master-passphrase-fallback!".to_owned());
        }
        s.submit_password_unlock(tx);
    });
    settle_runtime(&mut rt);
    assert!(
        rt.state.session.is_unlocked(),
        "master password fallback must unlock cleanly after passkey E2006"
    );
    assert_clean_frame_at_rest(&mut rt, size, "passkey-prf-e2006-recovered");
}

#[cfg(all(
    feature = "tooling",
    not(target_os = "ios"),
    not(target_os = "android")
))]
fn collect_paths_recursive(root: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        out.push(path.clone());
        if path.is_dir() {
            collect_paths_recursive(&path, out);
        }
    }
}

/// Verifies that a headless CLI audit invocation (`arxiph-app --scene <name> --tree <path>
/// --snap <path>`) writes both valid JSON tree and PNG snapshot files and exits cleanly WITHOUT
/// spawning the vault worker, desktop tray, X-Wing IPC server, SSH agent, or global shortcuts.
///
/// NOTE: On unpatched `main.rs` (which checked `rune::is_headless()` before Rune parsed CLI args),
/// this test intentionally fails because background services create `personal.db`, `ipc.sock`,
/// `ipc-server-identity.json`, and/or `ssh-agent.sock` in the isolated sandbox or hold the process
/// alive via `keep_running()`.
#[cfg(all(
    feature = "tooling",
    not(target_os = "ios"),
    not(target_os = "android")
))]
#[test]
fn desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services() {
    use std::io::Read as _;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

    let output_dir = tempfile::TempDir::new().expect("create output tempdir");
    let sandbox_dir = tempfile::TempDir::new().expect("create sandbox tempdir");

    let home_dir = sandbox_dir.path().join("home");
    let xdg_data_dir = sandbox_dir.path().join("xdg_data");
    let xdg_config_dir = sandbox_dir.path().join("xdg_config");
    let xdg_state_dir = sandbox_dir.path().join("xdg_state");
    let xdg_runtime_dir = sandbox_dir.path().join("xdg_runtime");
    let local_appdata_dir = sandbox_dir.path().join("local_appdata");
    let appdata_dir = sandbox_dir.path().join("appdata");
    let tmp_sandbox_dir = sandbox_dir.path().join("tmp");
    for dir in [
        &home_dir,
        &xdg_data_dir,
        &xdg_config_dir,
        &xdg_state_dir,
        &xdg_runtime_dir,
        &local_appdata_dir,
        &appdata_dir,
        &tmp_sandbox_dir,
    ] {
        std::fs::create_dir_all(dir).expect("create sandbox subdir");
    }

    let tree_path = output_dir.path().join("workspace-dark.tree.json");
    let snap_path = output_dir.path().join("workspace-dark.snap.png");

    let mut child = Command::new(env!("CARGO_BIN_EXE_arxiph-app"))
        .args(["--scene", "workspace-dark", "--tree"])
        .arg(&tree_path)
        .arg("--snap")
        .arg(&snap_path)
        .current_dir(sandbox_dir.path())
        .env("HOME", &home_dir)
        .env("USERPROFILE", &home_dir)
        .env("XDG_DATA_HOME", &xdg_data_dir)
        .env("XDG_CONFIG_HOME", &xdg_config_dir)
        .env("XDG_STATE_HOME", &xdg_state_dir)
        .env("XDG_RUNTIME_DIR", &xdg_runtime_dir)
        .env("LOCALAPPDATA", &local_appdata_dir)
        .env("APPDATA", &appdata_dir)
        .env("TMPDIR", &tmp_sandbox_dir)
        .env("TEMP", &tmp_sandbox_dir)
        .env("TMP", &tmp_sandbox_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", "")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arxiph-app headless audit");

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(exit_status) = child.try_wait().expect("poll headless child") {
            break exit_status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "arxiph-app --scene workspace-dark --tree ... --snap ... timed out after 30s \
                 (likely entered interactive keep_running() / tray / worker branch instead of headless)"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout_buf);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr_buf);
    }

    assert!(
        status.success(),
        "headless arxiph-app exited with {status}\nstdout:\n{stdout_buf}\nstderr:\n{stderr_buf}"
    );

    // 1. Both `--tree` (JSON) and `--snap` (PNG) outputs must be written and valid.
    let tree_bytes = std::fs::read(&tree_path).expect("headless run must write --tree file");
    assert!(!tree_bytes.is_empty(), "--tree output must be non-empty");
    let tree_json: serde_json::Value =
        serde_json::from_slice(&tree_bytes).expect("--tree output must be valid JSON");
    assert!(
        tree_json.is_object() || tree_json.is_array(),
        "--tree JSON root must be an object or array, got: {tree_json:?}"
    );

    let snap_bytes = std::fs::read(&snap_path).expect("headless run must write --snap file");
    assert!(
        snap_bytes.len() > 64 && snap_bytes.starts_with(PNG_MAGIC),
        "--snap output must be a valid PNG image (len={})",
        snap_bytes.len()
    );

    // 2. Zero vault worker / IPC server / SSH agent files may be created in the sandbox.
    let mut created_artifacts = Vec::new();
    for dir in [
        &home_dir,
        &xdg_data_dir,
        &xdg_config_dir,
        &xdg_state_dir,
        &xdg_runtime_dir,
        &local_appdata_dir,
        &appdata_dir,
        &tmp_sandbox_dir,
    ] {
        collect_paths_recursive(dir, &mut created_artifacts);
    }
    let unexpected_artifacts: Vec<_> = created_artifacts
        .into_iter()
        .filter(|path| {
            // Rune's GPU backend may populate its shader pipeline cache under
            // `$HOME/Library/Caches/rune/pipeline-cache` (macOS) or `$HOME/.cache/rune/pipeline-cache`
            // (Linux) during `--snap`. Reject every other file/directory (including any Arxiph
            // vault, IPC, SSH, config, or Application Support artifacts).
            let norm = path.to_string_lossy().replace('\\', "/");
            let is_rune_pipeline_cache = norm.contains("/Library/Caches/rune/pipeline-cache")
                || norm.ends_with("/Library")
                || norm.ends_with("/Library/Caches")
                || norm.ends_with("/Library/Caches/rune")
                || norm.contains("/.cache/rune/pipeline-cache")
                || norm.ends_with("/.cache")
                || norm.ends_with("/.cache/rune");
            !is_rune_pipeline_cache
        })
        .collect();
    assert!(
        unexpected_artifacts.is_empty(),
        "headless run must NOT create vault/IPC/SSH files in sandbox, found: {unexpected_artifacts:?}"
    );

    // 3. Zero tray, global shortcut, IPC, SSH, or vault worker startup/error diagnostics.
    let combined_logs = format!("{stdout_buf}\n{stderr_buf}");
    let combined_lower = combined_logs.to_ascii_lowercase();
    for forbidden in [
        "personal.db",
        "ipc.sock",
        "ipc-server-identity",
        "ssh-agent.sock",
        "desktoptray",
        "global shortcut",
        "register_global_shortcuts",
        "vaultworker",
        "startipcserver",
        "startsshagent",
    ] {
        assert!(
            !combined_lower.contains(forbidden),
            "headless run emitted forbidden background-service diagnostic ({forbidden}):\n{combined_logs}"
        );
    }
}
