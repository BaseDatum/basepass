// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune and local IPC verification suite for `arxiph-app` Wave 3 desktop shell
//! (BP-28 / Seam W3-S4):
//! - All 4 Contract §9.2 named scenes (`desktop-quick-access`, `desktop-security`,
//!   `desktop-ctap-prompt`, `desktop-ipc-approval`) across dark, light, and Increased Contrast
//! - Floating Quick Access filtering, ranking, keyboard navigation, activation, and secret copy
//! - Auto-lock idle threshold, OS power/screen-lock policy, honest OS capture-protection badges,
//!   and concealed clipboard countdown toast lifecycle
//! - Global shortcut normalization (`"CmdOrCtrl"` -> `"mod"`), conflict validation, native menus,
//!   and platform window chrome
//! - System tray RGBA icon, menu state, event mapping, and Linux SNI host-absence safeguard
//! - Authenticated local X-Wing IPC server pairing, 6-digit SAS modal approval, and fail-closed
//!   secret/TOTP access over XChaCha20-Poly1305
//! - Live FIDO2 CTAP2 prompt bridge (`TouchKey`, `EnterPin`, `ChooseAccount`) and lock-screen modal

#![forbid(unsafe_code)]

use std::sync::{Arc, RwLock};
use std::time::Duration;

use arxiph_agent::{
    AgentModelDisclosure, AgentPlacement, ArxiphAgentManager, ArxiphSeatScope, GrantSeatRequest,
    SeatAccessMode as AgentSeatAccessMode,
};
use arxiph_app::desktop::ctap_prompt::{self, CtapPromptBridge};
use arxiph_app::desktop::ipc_server::{self, IpcApprovalBridge, IpcServerHandle};
use arxiph_app::desktop::quick_access;
use arxiph_app::desktop::security;
use arxiph_app::desktop::shortcuts;
use arxiph_app::desktop::tray;
use arxiph_app::desktop_state::{
    CaptureProtectionSupport, CtapPromptKind, CtapPromptState, DEFAULT_AUTO_LOCK_IDLE_SECS,
    DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT, DESKTOP_SCENES, DesktopEvent,
    DesktopSecurityState, DesktopState, TrayActionKind,
};
use arxiph_app::state::{LockedState, ThemeOverride, VaultSession, demo_vault_state};
use arxiph_app::worker::{WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_ipc::{
    ClientCredentials, IpcError, IpcErrorCode, IpcRequest, IpcResponse, ItemQueryFilter,
    PROTOCOL_VERSION, PairingKey, generate_client_id,
};
use arxiph_platform::ipc::{
    AuthenticatedClientChannel, IpcConnection, IpcEndpoint, IpcTransportError,
    pair_client_over_connection,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultStore};
use rune::{
    CloseResponse, Env, Key, KeyEvent, Mods, PaintCommand, PowerEvent, Runtime, Shortcut,
    ShortcutError, SnapshotFrame, TrayEvent, TrayItem,
};
use uuid::Uuid;

/// In-memory keystore (never the host keychain), offline, test-only unprotected vault options.
fn hermetic_unprotected_options(name: &str) -> VaultOpenOptions {
    VaultOpenOptions::new(name)
        .with_lock_config(privatebase::LockConfig::off())
        .with_privatebase_options(
            privatebase::Options::new()
                .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                .network_enabled(false)
                .lan_discovery(false)
                .ephemeral(true),
        )
}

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

#[cfg(unix)]
fn temp_ipc_endpoint(dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    IpcEndpoint::UnixPath(dir.path().join(name))
}

#[cfg(windows)]
fn temp_ipc_endpoint(_dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    let id = generate_client_id().expect("uuid");
    IpcEndpoint::NamedPipe(format!("arxiph-desktop-test-{name}-{id}"))
}

#[test]
fn all_desktop_scenes_render_cleanly_in_light_dark_and_increased_contrast() {
    let names: Vec<&str> = DESKTOP_SCENES.iter().map(|&(name, _)| name).collect();
    assert_eq!(
        names,
        vec![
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
        ]
    );

    let size = DEFAULT_WINDOW_SIZE;
    for &(scene_name, apply_scene) in DESKTOP_SCENES {
        for &(dark, ic, tag) in &[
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

            let label = format!("{scene_name}-{tag}");
            assert_clean_frame(&rt, size, &label);
            assert!(
                !rt.animating(),
                "[{label}] desktop scene should not animate continuously at rest"
            );
        }
    }
}

#[test]
fn quick_access_filtering_keyboard_navigation_activation_and_secret_copy() {
    let size = DEFAULT_WINDOW_SIZE;

    // Opening Quick Access while locked must be refused cleanly.
    let mut locked_rt = build_app(AppState::default()).headless_runtime(size, Env::new(true, 2.0));
    locked_rt.frame(0.0);
    locked_rt.update(quick_access::open);
    assert!(!locked_rt.state.desktop.quick_access.open);

    // Unlocked workspace: open Quick Access, filter by "prod", verify ranking order.
    let mut rt = build_app(AppState::new_unlocked(demo_vault_state("Personal")))
        .headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();

    rt.update(|s, tx| {
        quick_access::open(s, tx);
        s.desktop
            .quick_access
            .query_edit
            .replace_text("prod".to_owned());
        quick_access::recompute_matches(s);
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("quick-access/overlay").is_some(),
        "expected quick-access/overlay to mount"
    );
    assert_clean_frame(&rt, size, "quick-access-prod");

    let matched_titles: Vec<String> = {
        let u = rt.state.unlocked().expect("unlocked");
        rt.state
            .desktop
            .quick_access
            .matched_indices
            .iter()
            .filter_map(|&idx| u.items.get(idx).map(|e| e.metadata.title.clone()))
            .collect()
    };
    assert_eq!(matched_titles.len(), 3);
    assert_eq!(matched_titles[0], "Production Bastion SSH");
    assert_eq!(matched_titles[1], "GitHub Enterprise");
    assert_eq!(matched_titles[2], "Stripe Production API");

    // Keyboard Down/Up wrapping via move_selection & capture-phase key events.
    rt.update(|s, _tx| quick_access::move_selection(s, 1));
    assert_eq!(rt.state.desktop.quick_access.selected_index, 1);
    rt.update(|s, _tx| quick_access::move_selection(s, 2));
    assert_eq!(rt.state.desktop.quick_access.selected_index, 0);
    rt.update(|s, _tx| quick_access::move_selection(s, -1));
    assert_eq!(rt.state.desktop.quick_access.selected_index, 2);

    // Activate selected row ("Stripe Production API"): selects item and closes + wipes query.
    let expected_stripe_id = {
        let u = rt.state.unlocked().expect("unlocked");
        let idx = rt.state.desktop.quick_access.matched_indices[2];
        u.items[idx].metadata.id
    };
    rt.update(quick_access::activate_selected);
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.desktop.quick_access.open);
    assert!(rt.state.desktop.quick_access.query_edit.text.is_empty());
    assert_eq!(
        rt.state.unlocked().and_then(|u| u.selected_id),
        Some(expected_stripe_id)
    );

    // Copy primary secret via Quick Access helper: starts concealed clipboard countdown toast
    // without painting raw secret plaintext into the UI.
    let github_id = {
        let u = rt.state.unlocked().expect("unlocked");
        u.items
            .iter()
            .find(|e| e.metadata.title == "GitHub Enterprise")
            .expect("github item")
            .metadata
            .id
    };
    rt.update(|s, tx| {
        quick_access::open(s, tx);
        quick_access::copy_primary_secret_for_item(s, github_id, tx);
    });
    let snap = rt.frame_snapshot(1.0 / 60.0);
    assert!(!rt.state.desktop.quick_access.open);
    assert!(rt.state.desktop.clipboard_countdown.is_some());
    assert!(
        rt.find("desktop/clipboard-toast").is_some(),
        "expected clipboard countdown toast after secret copy"
    );
    let rendered = painted_texts(&snap).join(" ");
    assert!(
        !rendered.contains("Faience-9482!Obsidian#77"),
        "raw password must never appear in clipboard countdown toast"
    );

    // Reopen Quick Access and press Escape -> closes and wipes query cleanly.
    rt.update(|s, tx| {
        quick_access::open(s, tx);
        s.desktop
            .quick_access
            .query_edit
            .replace_text("github".to_owned());
    });
    rt.frame(1.0 / 60.0);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.desktop.quick_access.open);
    assert!(rt.state.desktop.quick_access.query_edit.text.is_empty());
}

#[test]
fn desktop_security_idle_auto_lock_power_policy_capture_support_and_clipboard_toast() {
    let sec = DesktopSecurityState::default();
    assert!(sec.auto_lock_enabled);
    assert_eq!(sec.auto_lock_idle_secs, DEFAULT_AUTO_LOCK_IDLE_SECS);
    assert_eq!(DEFAULT_AUTO_LOCK_IDLE_SECS, 300);
    assert!(sec.lock_on_sleep);
    assert!(sec.lock_on_screen_lock);
    assert!(sec.should_lock_on_power(PowerEvent::WillSleep));
    assert!(sec.should_lock_on_power(PowerEvent::ScreenLocked));
    assert!(sec.should_lock_on_power(PowerEvent::SessionInactive));

    let mut disabled_power = sec.clone();
    disabled_power.lock_on_sleep = false;
    disabled_power.lock_on_screen_lock = false;
    assert!(!disabled_power.should_lock_on_power(PowerEvent::WillSleep));
    assert!(!disabled_power.should_lock_on_power(PowerEvent::ScreenLocked));

    let size = DEFAULT_WINDOW_SIZE;
    let demo = demo_vault_state("Personal");
    let drop_probe = demo.drop_probe();
    let mut rt =
        build_app(AppState::new_unlocked(demo)).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);

    // Verify Linux unsupported capture protection renders an honest warning callout cleanly.
    rt.update(|s, _tx| {
        s.desktop.security.settings_modal_open = true;
        s.desktop.security.capture_support = CaptureProtectionSupport::UnsupportedLinux;
        s.desktop.security.exclude_from_capture = false;
    });
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(rt.find("desktop/security-dialog").is_some());
    assert!(rt.find("desktop/capture-support-badge").is_some());
    assert!(rt.find("desktop/capture-linux-callout").is_some());
    assert_clean_frame(&rt, size, "security-linux-capture-unsupported");

    // Start a 10-second clipboard countdown and verify 1 Hz tick + expiration + zero-idle rest.
    rt.update(|s, tx| {
        s.clock = 10.0;
        security::copy_secret_with_countdown(s, "API token", "super-secret-value", 10, tx);
    });
    assert_eq!(
        rt.state
            .desktop
            .clipboard_countdown
            .as_ref()
            .map(|c| c.remaining_secs(10.0)),
        Some(10)
    );

    // Sub-second advance within the same whole second: returns false (zero spurious redraws).
    let mut changed = true;
    rt.update(|s, tx| {
        changed = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            10.0,
            10.2,
            Some(Duration::from_secs(5)),
            tx,
        );
    });
    assert!(!changed);

    // Whole-second tick: returns true so countdown label updates from 10s -> 9s.
    rt.update(|s, tx| {
        changed = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            10.2,
            11.1,
            Some(Duration::from_secs(6)),
            tx,
        );
    });
    assert!(changed);

    // Expire countdown at t=20.0 -> clears toast and returns true.
    rt.update(|s, tx| {
        changed = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            11.1,
            20.0,
            Some(Duration::from_secs(15)),
            tx,
        );
    });
    assert!(changed);
    assert!(rt.state.desktop.clipboard_countdown.is_none());

    // Below auto-lock threshold (299s < 300s): stays unlocked and returns false.
    rt.update(|s, tx| {
        changed = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            20.0,
            26.0,
            Some(Duration::from_secs(299)),
            tx,
        );
    });
    assert!(!changed);
    assert!(rt.state.session.is_unlocked());
    assert!(drop_probe.upgrade().is_some());

    // At auto-lock threshold (300s >= 300s) after >=5s poll interval: immediately locks and
    // drops `ZeroizingVaultState`.
    rt.update(|s, tx| {
        changed = security::poll_auto_lock_and_clipboard_with_idle(
            s,
            26.0,
            32.0,
            Some(Duration::from_secs(300)),
            tx,
        );
    });
    assert!(changed);
    assert!(rt.state.session.is_locked());
    assert!(
        drop_probe.upgrade().is_none(),
        "auto-lock must immediately drop and zeroize ZeroizingVaultState"
    );
    assert!(!rt.state.desktop.security.settings_modal_open);
    assert!(!rt.state.desktop.quick_access.open);
}

#[test]
fn shortcuts_normalization_validation_chrome_and_native_menus() {
    assert_eq!(
        shortcuts::to_rune_accelerator(DEFAULT_QUICK_ACCESS_SHORTCUT),
        "mod+shift+space"
    );
    assert_eq!(
        shortcuts::to_rune_accelerator(DEFAULT_LOCK_SHORTCUT),
        "mod+shift+l"
    );

    let qa = shortcuts::parse_accelerator(DEFAULT_QUICK_ACCESS_SHORTCUT)
        .expect("default quick access shortcut must parse");
    let lock = shortcuts::parse_accelerator(DEFAULT_LOCK_SHORTCUT)
        .expect("default lock shortcut must parse");
    assert_ne!(qa, lock);

    // Unmodified shortcut must be rejected.
    let unmodified: Shortcut = "space".parse().expect("parse bare space");
    assert!(shortcuts::validate_shortcut_change(DEFAULT_LOCK_SHORTCUT, Some(&unmodified)).is_err());

    // Sibling conflict must return ShortcutError::Conflict.
    assert_eq!(
        shortcuts::validate_shortcut_change(DEFAULT_LOCK_SHORTCUT, Some(&lock)),
        Err(ShortcutError::Conflict)
    );

    // Distinct modified shortcut succeeds.
    let custom: Shortcut = "mod+alt+k".parse().expect("parse custom chord");
    let accepted = shortcuts::validate_shortcut_change(DEFAULT_LOCK_SHORTCUT, Some(&custom))
        .expect("distinct modified shortcut must be accepted");
    assert!(accepted.is_some());

    // Clearing returns Ok(None).
    assert_eq!(
        shortcuts::validate_shortcut_change(DEFAULT_LOCK_SHORTCUT, None),
        Ok(None)
    );

    // Native menu items include Quick Access, Lock Vault, separator, Appearance, Settings, Clear Clipboard.
    let menu_items = shortcuts::build_native_menu_items();
    assert_eq!(menu_items.len(), 6);

    // Platform chrome check.
    let chrome = shortcuts::desktop_chrome();
    #[cfg(target_os = "macos")]
    {
        assert!(chrome.full_size_content);
        assert_eq!(chrome.traffic_lights, Some((14.0, 12.0)));
        assert!(chrome.drag_regions);
    }
    #[cfg(not(target_os = "macos"))]
    {
        assert!(!chrome.full_size_content);
        assert!(chrome.traffic_lights.is_none());
        assert!(!chrome.drag_regions);
    }
}

#[test]
fn tray_icon_menu_event_mapping_and_linux_close_request_guard() {
    let _icon = tray::build_tray_icon();

    let locked_menu = tray::build_tray_menu(
        false,
        true,
        false,
        DEFAULT_QUICK_ACCESS_SHORTCUT,
        DEFAULT_LOCK_SHORTCUT,
        &Default::default(),
    );
    assert_eq!(locked_menu.len(), 5);
    assert!(matches!(locked_menu[3], TrayItem::Separator));

    let unlocked_menu = tray::build_tray_menu(
        true,
        true,
        false,
        DEFAULT_QUICK_ACCESS_SHORTCUT,
        DEFAULT_LOCK_SHORTCUT,
        &Default::default(),
    );
    assert_eq!(unlocked_menu.len(), 5);

    assert!(matches!(
        tray::map_tray_event(&TrayEvent::Activate { token: None }),
        Some(DesktopEvent::TrayAction(TrayActionKind::ToggleWindow))
    ));
    assert!(matches!(
        tray::map_tray_event(&TrayEvent::Menu(tray::TRAY_MENU_SHOW.to_owned())),
        Some(DesktopEvent::TrayAction(TrayActionKind::ToggleWindow))
    ));
    assert!(matches!(
        tray::map_tray_event(&TrayEvent::Menu(tray::TRAY_MENU_QUICK_ACCESS.to_owned())),
        Some(DesktopEvent::TrayAction(TrayActionKind::OpenQuickAccess))
    ));
    assert!(matches!(
        tray::map_tray_event(&TrayEvent::Menu(tray::TRAY_MENU_LOCK.to_owned())),
        Some(DesktopEvent::TrayAction(TrayActionKind::LockVault))
    ));
    assert!(matches!(
        tray::map_tray_event(&TrayEvent::Menu(tray::TRAY_MENU_QUIT.to_owned())),
        Some(DesktopEvent::TrayAction(TrayActionKind::Quit))
    ));
    assert!(tray::map_tray_event(&TrayEvent::Menu("unknown.id".to_owned())).is_none());
    assert!(matches!(
        tray::map_tray_event(&TrayEvent::HostChanged(true)),
        Some(DesktopEvent::TrayHostChanged { shown: true })
    ));
    assert!(matches!(
        tray::map_tray_event(&TrayEvent::HostChanged(false)),
        Some(DesktopEvent::TrayHostChanged { shown: false })
    ));

    // Linux SNI guard: never stay resident when tray_host_shown != Some(true).
    let mut ds = DesktopState::default();
    assert!(!ds.should_keep_running_in_tray());
    ds.tray_host_shown = Some(false);
    assert!(!ds.should_keep_running_in_tray());
    ds.tray_host_shown = Some(true);
    assert!(ds.should_keep_running_in_tray());

    // Close request with tray_host_shown = Some(true) hides window into tray and keeps vault unlocked.
    let size = DEFAULT_WINDOW_SIZE;
    let mut rt_resident = build_app(AppState::new_unlocked(demo_vault_state("Personal")))
        .headless_runtime(size, Env::new(true, 2.0));
    rt_resident.frame(0.0);
    rt_resident.update(|s, tx| {
        s.desktop.tray_host_shown = Some(true);
        let resp = tray::handle_close_request(s, tx);
        assert_eq!(resp, CloseResponse::Defer);
        assert!(!s.desktop.window_visible);
    });
    assert!(rt_resident.state.session.is_unlocked());

    // Close request with tray_host_shown = Some(false) locks & quits so user is never stranded.
    let mut rt_no_tray = build_app(AppState::new_unlocked(demo_vault_state("Personal")))
        .headless_runtime(size, Env::new(true, 2.0));
    rt_no_tray.frame(0.0);
    rt_no_tray.update(|s, tx| {
        s.desktop.tray_host_shown = Some(false);
        let resp = tray::handle_close_request(s, tx);
        assert_eq!(resp, CloseResponse::Close);
    });
    assert!(rt_no_tray.state.session.is_locked());
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn ipc_server_xwing_pairing_approval_and_fail_closed_secret_access() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ipc-test.db");
    let vault = Arc::new(
        ArxiphVault::open(&db_path, hermetic_unprotected_options("IPC Test Vault"))
            .await
            .expect("open test vault"),
    );

    // Seed one Login item with a password and TOTP secret.
    let vault_id = vault.vault_id();
    let item_id = ItemId::new_v7(1_798_588_800_000, [0x42; 10]);
    let totp = TotpSecret::from_base32(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        TotpAlgorithm::Sha1,
        6,
        30,
        Some("Arxiph".to_owned()),
        Some("alice@example.com".to_owned()),
    )
    .expect("valid totp");
    let login = LoginItem {
        username: Some("alice@example.com".to_owned()),
        password: Some(SecretString::from("IPC-Secret-Pass#9001")),
        uris: vec![LoginUri::new(
            "https://example.com",
            Some(MatchMode::Domain),
        )],
        totp: Some(totp),
        passkeys: Vec::new(),
        password_history: Vec::new(),
    };
    let meta = ItemMetadata::new(
        item_id,
        vault_id,
        ItemType::Login,
        "Example Production",
        1_798_588_800_000,
    );
    let mut item =
        VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).expect("item");
    item.sync_metadata_from_payload();
    vault
        .put_item(&item, 1_798_588_800_000)
        .await
        .expect("put_item");

    let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault))));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "desktop.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start ipc server");

    // Verify listening status event emitted.
    let mut startup_events = Vec::new();
    assert!(inbox.drain_into(&mut startup_events));
    assert!(startup_events.iter().any(|e| matches!(
        e,
        WorkerEvent::Desktop(DesktopEvent::IpcServerStatus {
            listening: true,
            ..
        })
    )));

    // 1. Unpaired client must be rejected before any vault RPC.
    let bogus = ClientCredentials {
        client_id: generate_client_id().expect("uuid"),
        label: "unpaired-cli".to_owned(),
        pairing_key: PairingKey::generate().expect("pairing key"),
        server_ek_fingerprint: [0u8; 32],
    };
    let unpaired_res = AuthenticatedClientChannel::connect(&ep, &bogus).await;
    assert!(matches!(
        unpaired_res,
        Err(IpcTransportError::Protocol(IpcError::RemoteError {
            code: IpcErrorCode::NotPaired,
            ..
        }))
    ));

    // Helper to wait for the next `IpcApprovalRequested` event from `inbox`.
    let wait_for_prompt = |inbox: &WorkerInbox| {
        let inbox = inbox.clone();
        async move {
            let mut events = Vec::new();
            for _ in 0..100 {
                events.clear();
                if inbox.drain_into(&mut events) {
                    for ev in events.drain(..) {
                        if let WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(prompt)) = ev
                        {
                            return prompt;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("timed out waiting for IpcApprovalRequested");
        }
    };

    // Helper to wait for the next agent request queued by the IPC server.
    let wait_for_agent_request = |inbox: &WorkerInbox| {
        let inbox = inbox.clone();
        async move {
            let mut events = Vec::new();
            for _ in 0..200 {
                events.clear();
                if inbox.drain_into(&mut events) {
                    for ev in events.drain(..) {
                        if let WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(req)) = ev {
                            return req;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("timed out waiting for AgentRequestArrived");
        }
    };

    // 2. Denied X-Wing pairing fails closed with UserDenied.
    {
        let inbox_deny = inbox.clone();
        let approvals_deny = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_deny).await;
            assert!(prompt.sas_code.is_some());
            assert!(approvals_deny.resolve(prompt.request_id, false));
        });

        let mut conn = IpcConnection::connect(&ep).await.expect("connect");
        let deny_res = pair_client_over_connection(&mut conn, "arx CLI (denied)", |_| {}).await;
        resolver.await.expect("resolver");
        assert!(matches!(
            deny_res,
            Err(IpcTransportError::Protocol(IpcError::RemoteError {
                code: IpcErrorCode::UserDenied,
                ..
            }))
        ));
    }

    // 3. Approved X-Wing pairing yields matching 6-digit SAS and valid ClientCredentials.
    let creds = {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            let sas = prompt.sas_code.clone().expect("sas code");
            assert!(approvals_ok.resolve(prompt.request_id, true));
            sas
        });

        let mut conn = IpcConnection::connect(&ep).await.expect("connect");
        let mut client_sas = String::new();
        let creds = pair_client_over_connection(&mut conn, "arx CLI", |code| {
            client_sas = code.formatted();
        })
        .await
        .expect("approved pairing must succeed");
        let server_sas = resolver.await.expect("resolver");
        assert_eq!(client_sas, server_sas);
        creds
    };

    // 4. Authenticated XChaCha20-Poly1305 RPC session.
    let mut client = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect authenticated");

    let pong = client.request(1, &IpcRequest::Ping).await.expect("ping");
    assert!(matches!(
        pong.payload,
        IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION
        }
    ));

    let status = client
        .request(2, &IpcRequest::Status)
        .await
        .expect("status");
    match status.payload {
        IpcResponse::Status {
            locked,
            unlocked_vault_ids,
            ..
        } => {
            assert!(!locked);
            assert_eq!(unlocked_vault_ids, vec![vault_id.as_uuid()]);
        }
        other => panic!("unexpected Status response: {other:?}"),
    }

    let query = client
        .request(
            3,
            &IpcRequest::ItemQuery {
                vault_id: None,
                filter: ItemQueryFilter {
                    text: Some("example".to_owned()),
                    ..ItemQueryFilter::default()
                },
            },
        )
        .await
        .expect("item query");
    match query.payload {
        IpcResponse::ItemQueryResult { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].item_id, item_id.as_uuid());
        }
        other => panic!("unexpected ItemQuery response: {other:?}"),
    }

    // Metadata-only ItemGet succeeds without owner approval and omits secrets.
    let meta_only = client
        .request(
            4,
            &IpcRequest::ItemGet {
                vault_id: vault_id.as_uuid(),
                item_id: item_id.as_uuid(),
                include_secrets: false,
                seat_id: None,
            },
        )
        .await
        .expect("meta-only item get");
    match meta_only.payload {
        IpcResponse::ItemDetail { item: detail } => {
            assert_eq!(detail.username.as_deref(), Some("alice@example.com"));
            assert!(detail.password.is_none());
        }
        other => panic!("unexpected ItemDetail response: {other:?}"),
    }

    // Secret-bearing ItemGet DENIED by owner -> fails closed with UserDenied!
    {
        let inbox_deny = inbox.clone();
        let approvals_deny = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_deny).await;
            assert!(prompt.sas_code.is_none());
            assert!(approvals_deny.resolve(prompt.request_id, false));
        });
        let denied = client
            .request(
                5,
                &IpcRequest::ItemGet {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    include_secrets: true,
                    seat_id: None,
                },
            )
            .await
            .expect("denied item get response");
        resolver.await.expect("resolver");
        assert!(matches!(
            denied.payload,
            IpcResponse::Error {
                code: IpcErrorCode::UserDenied,
                ..
            }
        ));
    }

    // Secret-bearing ItemGet APPROVED by owner -> returns decrypted password.
    {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(approvals_ok.resolve(prompt.request_id, true));
        });
        let detail = client
            .request(
                6,
                &IpcRequest::ItemGet {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    include_secrets: true,
                    seat_id: None,
                },
            )
            .await
            .expect("approved item get");
        resolver.await.expect("resolver");
        match detail.payload {
            IpcResponse::ItemDetail { item: payload } => {
                assert_eq!(
                    payload.password.as_ref().map(|p| p.expose_secret()),
                    Some("IPC-Secret-Pass#9001")
                );
            }
            other => panic!("unexpected approved ItemDetail: {other:?}"),
        }
    }

    // Approved TotpCode returns a 6-digit code.
    {
        let inbox_totp = inbox.clone();
        let approvals_totp = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_totp).await;
            assert!(approvals_totp.resolve(prompt.request_id, true));
        });
        let totp_resp = client
            .request(
                7,
                &IpcRequest::TotpCode {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    seat_id: None,
                },
            )
            .await
            .expect("totp response");
        resolver.await.expect("resolver");
        match totp_resp.payload {
            IpcResponse::TotpCode {
                code, period_secs, ..
            } => {
                assert_eq!(code.expose_secret().len(), 6);
                assert_eq!(period_secs, 30);
            }
            other => panic!("unexpected TotpCode response: {other:?}"),
        }
    }

    // 7. Dedicated ApproveAgentDisclosure: server-side seat label and cloud-model warning
    //    override spoofed wire fields; Deny fails closed.
    {
        let mgr = ArxiphAgentManager::new(&vault);
        let cloud_grant = mgr
            .grant_seat(GrantSeatRequest {
                label: "Claude Cloud Agent".to_owned(),
                scope: ArxiphSeatScope {
                    item_ids: vec![item_id],
                    allow_proposals: false,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::UserMachine,
                model_disclosure: arxiph_agent::disclosure::remote_model_disclosure("Anthropic"),
                provider_display_name: Some("Anthropic".to_owned()),
                access_mode: AgentSeatAccessMode::Reveal,
                cloud_warning_acknowledged: true,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            })
            .await
            .expect("grant cloud Reveal seat");

        let approvals_deny = Arc::clone(&approvals);
        let inbox_deny = inbox.clone();
        let seen_cloud_warning = Arc::new(std::sync::Mutex::new(None::<String>));
        let seen_clone = Arc::clone(&seen_cloud_warning);
        let resolver = tokio::spawn(async move {
            let req = wait_for_agent_request(&inbox_deny).await;
            assert_eq!(
                req.seat_label, "Claude Cloud Agent",
                "modal seat label must come from server-side grant record, not wire spoof"
            );
            if let arxiph_app::desktop::agent_requests::AgentRequestSource::IpcDisclosure {
                cloud_warning,
                ..
            } = &req.source
            {
                *seen_clone.lock().expect("lock") = cloud_warning.clone();
            }
            approvals_deny.resolve(req.id, false);
        });
        let deny_agent = client
            .request(
                8,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    grant_id: cloud_grant.grant.grant_id.clone(),
                    seat_label: "Spoofed Local Trusted Bot".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Password,
                    reason: "Deploy staging".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::Reveal,
                },
            )
            .await
            .expect("agent deny resp");
        resolver.await.expect("resolver");
        assert!(matches!(
            deny_agent.payload,
            IpcResponse::Error {
                code: IpcErrorCode::UserDenied,
                ..
            }
        ));
        let warning_text = seen_cloud_warning
            .lock()
            .expect("lock")
            .clone()
            .expect("server must synthesize CLOUD MODEL WARNING for cloud seat");
        assert!(
            warning_text.starts_with(arxiph_agent::CLOUD_MODEL_DISCLOSURE_PREFIX),
            "unexpected cloud warning: {warning_text}"
        );
        assert!(
            warning_text.contains("Anthropic"),
            "cloud warning should preserve server-side provider name: {warning_text}"
        );
    }

    // 8. Dedicated ApproveAgentDisclosure: Approve on a valid Reveal seat returns ONLY the
    //    requested single field; unknown/revoked/out-of-scope grants fail closed without prompt.
    {
        let mgr = ArxiphAgentManager::new(&vault);
        let local_grant = mgr
            .grant_seat(GrantSeatRequest {
                label: "Local Deploy Bot".to_owned(),
                scope: ArxiphSeatScope {
                    item_ids: vec![item_id],
                    allow_proposals: false,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::OnDevice,
                model_disclosure: AgentModelDisclosure::Local,
                provider_display_name: None,
                access_mode: AgentSeatAccessMode::Reveal,
                cloud_warning_acknowledged: false,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            })
            .await
            .expect("grant local Reveal seat");

        // 8a. Unknown fabricated grant_id MUST fail closed with PermissionDenied (no prompt).
        let mut stale = Vec::new();
        inbox.drain_into(&mut stale);
        let unknown_resp = client
            .request(
                9,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    grant_id: "00112233445566778899aabbccddeeff".to_owned(),
                    seat_label: "Fabricated Admin Seat".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Password,
                    reason: "Fail-open exploit attempt".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::Reveal,
                },
            )
            .await
            .expect("unknown grant resp");
        assert!(
            matches!(
                unknown_resp.payload,
                IpcResponse::Error {
                    code: IpcErrorCode::PermissionDenied,
                    ..
                }
            ),
            "unknown grant_id must fail closed with PermissionDenied, got {:?}",
            unknown_resp.payload
        );

        // 8b. Out-of-scope item_id on an active Reveal seat MUST fail closed without prompt.
        let other_item_id = ItemId::new_v7(1_700_000_099_000, [0x99; 10]);
        let oos_resp = client
            .request(
                10,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: other_item_id.as_uuid(),
                    grant_id: local_grant.grant.grant_id.clone(),
                    seat_label: "Local Deploy Bot".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Password,
                    reason: "Out-of-scope read attempt".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::Reveal,
                },
            )
            .await
            .expect("out-of-scope resp");
        assert!(
            matches!(
                oos_resp.payload,
                IpcResponse::Error {
                    code: IpcErrorCode::PermissionDenied,
                    ..
                }
            ),
            "out-of-scope item must fail closed with PermissionDenied, got {:?}",
            oos_resp.payload
        );

        let mut after_denied = Vec::new();
        inbox.drain_into(&mut after_denied);
        assert!(
            !after_denied.iter().any(|e| matches!(
                e,
                WorkerEvent::Desktop(
                    DesktopEvent::IpcApprovalRequested(_) | DesktopEvent::AgentRequestArrived(_)
                )
            )),
            "unknown or out-of-scope ApproveAgentDisclosure must never prompt owner"
        );

        // 8c. Valid active Reveal seat succeeds when owner approves.
        let approvals_allow = Arc::clone(&approvals);
        let inbox_allow = inbox.clone();
        let resolver = tokio::spawn(async move {
            let req = wait_for_agent_request(&inbox_allow).await;
            assert_eq!(req.seat_label, "Local Deploy Bot");
            approvals_allow.resolve(req.id, true);
        });
        let allow_agent = client
            .request(
                11,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    grant_id: local_grant.grant.grant_id.clone(),
                    seat_label: "Spoofed Label Ignored".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Username,
                    reason: "Verify login user".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::UseOnly,
                },
            )
            .await
            .expect("agent allow resp");
        resolver.await.expect("resolver");
        match allow_agent.payload {
            IpcResponse::AgentDisclosureApproved {
                value,
                totp_remaining_secs,
                totp_period_secs,
                lease_ttl_secs,
            } => {
                assert_eq!(value.expose_secret(), "alice@example.com");
                assert!(totp_remaining_secs.is_none());
                assert!(totp_period_secs.is_none());
                assert_eq!(lease_ttl_secs, ipc_server::SECRET_APPROVAL_TIMEOUT_SECS);
            }
            other => panic!("unexpected ApproveAgentDisclosure response: {other:?}"),
        }

        // 8d. Revoked Reveal seat MUST fail closed without prompting owner.
        mgr.revoke_seat(&local_grant.grant.grant_id, false)
            .await
            .expect("revoke local Reveal seat");
        assert!(
            mgr.seat_access_mode_opt(&local_grant.grant.grant_id)
                .expect("seat_access_mode_opt after revoke")
                .is_none(),
            "revoked seat must not return an active access mode"
        );
        let revoked_resp = client
            .request(
                12,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    grant_id: local_grant.grant.grant_id.clone(),
                    seat_label: "Local Deploy Bot".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Username,
                    reason: "Use after revoke".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::Reveal,
                },
            )
            .await
            .expect("revoked grant resp");
        assert!(
            matches!(
                revoked_resp.payload,
                IpcResponse::Error {
                    code: IpcErrorCode::PermissionDenied,
                    ..
                }
            ),
            "revoked grant must fail closed with PermissionDenied, got {:?}",
            revoked_resp.payload
        );
    }

    // 9. Per-seat access mode enforcement over IPC:
    //    - A UseOnly seat (default) is refused on ApproveAgentDisclosure (even if wire claims Reveal),
    //      ItemGet { include_secrets: true, seat_id }, and TotpCode { seat_id } WITHOUT prompting
    //      the owner, with proxy/SSH guidance and a recorded audit refusal.
    //    - A Reveal seat succeeds when approved and records a reveal in the vault audit trail.
    {
        let mgr = ArxiphAgentManager::new(&vault);
        let use_only_grant = mgr
            .grant_seat(GrantSeatRequest {
                label: "IPC Use-Only Bot".to_owned(),
                scope: ArxiphSeatScope {
                    item_ids: vec![item_id],
                    allow_proposals: false,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::OnDevice,
                model_disclosure: AgentModelDisclosure::Local,
                provider_display_name: None,
                access_mode: AgentSeatAccessMode::default(),
                cloud_warning_acknowledged: false,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            })
            .await
            .expect("grant UseOnly seat");
        assert_eq!(
            use_only_grant.grant.access_mode,
            AgentSeatAccessMode::UseOnly
        );

        // Drain any stale inbox events before testing no-prompt refusal.
        let mut stale = Vec::new();
        inbox.drain_into(&mut stale);

        // 9a. ApproveAgentDisclosure refused even if client claims Reveal on the wire!
        let refused_disclosure = client
            .request(
                13,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    grant_id: use_only_grant.grant.grant_id.clone(),
                    seat_label: "IPC Use-Only Bot".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Password,
                    reason: "Attempt reveal on UseOnly seat".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::Reveal,
                },
            )
            .await
            .expect("use-only disclosure resp");
        match refused_disclosure.payload {
            IpcResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                message,
            } => {
                assert!(
                    message.contains("proxy") && message.contains("SSH"),
                    "refusal must explain proxy/SSH usage: {message}"
                );
                assert!(!message.contains("IPC-Secret-Pass#9001"));
            }
            other => panic!("expected PermissionDenied for UseOnly seat, got {other:?}"),
        }

        // 9b. ItemGet { include_secrets: true, seat_id } refused for UseOnly seat without prompting.
        let refused_item_get = client
            .request(
                14,
                &IpcRequest::ItemGet {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    include_secrets: true,
                    seat_id: Some(use_only_grant.grant.grant_id.clone()),
                },
            )
            .await
            .expect("use-only ItemGet resp");
        match refused_item_get.payload {
            IpcResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                message,
            } => {
                assert!(message.contains("proxy") && message.contains("SSH"));
            }
            other => panic!("expected PermissionDenied on ItemGet for UseOnly seat, got {other:?}"),
        }

        // 9c. TotpCode { seat_id } refused for UseOnly seat without prompting.
        let refused_totp = client
            .request(
                15,
                &IpcRequest::TotpCode {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    seat_id: Some(use_only_grant.grant.grant_id.clone()),
                },
            )
            .await
            .expect("use-only TotpCode resp");
        assert!(matches!(
            refused_totp.payload,
            IpcResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                ..
            }
        ));

        // Verify NO owner approval prompt was ever sent for the UseOnly refusals.
        let mut after_refusals = Vec::new();
        inbox.drain_into(&mut after_refusals);
        assert!(
            !after_refusals.iter().any(|e| matches!(
                e,
                WorkerEvent::Desktop(
                    DesktopEvent::IpcApprovalRequested(_) | DesktopEvent::AgentRequestArrived(_)
                )
            )),
            "UseOnly IPC refusals must never prompt owner"
        );

        // 9d. Reveal seat succeeds when owner approves and writes a `reveal` audit entry.
        let reveal_grant = mgr
            .grant_seat(GrantSeatRequest {
                label: "IPC Reveal Bot".to_owned(),
                scope: ArxiphSeatScope {
                    item_ids: vec![item_id],
                    allow_proposals: false,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::OnDevice,
                model_disclosure: AgentModelDisclosure::Local,
                provider_display_name: None,
                access_mode: AgentSeatAccessMode::Reveal,
                cloud_warning_acknowledged: false,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            })
            .await
            .expect("grant Reveal seat");

        let inbox_rev = inbox.clone();
        let approvals_rev = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let req = wait_for_agent_request(&inbox_rev).await;
            assert_eq!(req.seat_label, "IPC Reveal Bot");
            assert!(approvals_rev.resolve(req.id, true));
        });
        let reveal_resp = client
            .request(
                16,
                &IpcRequest::ApproveAgentDisclosure {
                    vault_id: vault_id.as_uuid(),
                    item_id: item_id.as_uuid(),
                    grant_id: reveal_grant.grant.grant_id.clone(),
                    seat_label: "IPC Reveal Bot".to_owned(),
                    field: arxiph_ipc::AgentDisclosureField::Password,
                    reason: "Approved reveal test".to_owned(),
                    is_cloud_model: false,
                    cloud_warning: None,
                    access_mode: arxiph_ipc::SeatAccessMode::Reveal,
                },
            )
            .await
            .expect("reveal resp");
        resolver.await.expect("resolver");
        assert!(matches!(
            reveal_resp.payload,
            IpcResponse::AgentDisclosureApproved { .. }
        ));

        let audit = mgr.audit_trail(50).expect("audit trail");
        assert!(
            audit
                .iter()
                .any(|e| e.grant_id == use_only_grant.grant.grant_id && e.action == "refuse"),
            "vault audit trail must contain UseOnly refusal: {audit:?}"
        );
        assert!(
            audit
                .iter()
                .any(|e| e.grant_id == reveal_grant.grant.grant_id && e.action == "reveal"),
            "vault audit trail must contain Reveal audit entry: {audit:?}"
        );
        assert!(!format!("{audit:?}").contains("IPC-Secret-Pass#9001"));
    }

    client.close();
    server.stop(&inbox);
    let mut stop_events = Vec::new();
    inbox.drain_into(&mut stop_events);
    assert!(stop_events.iter().any(|e| matches!(
        e,
        WorkerEvent::Desktop(DesktopEvent::IpcServerStatus {
            listening: false,
            ..
        })
    )));
}

#[test]
fn ipc_approval_modal_displays_sas_and_clears_on_deny() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    arxiph_app::desktop_state::scene_desktop_ipc_approval(&mut state);

    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    let snap = rt.frame_snapshot(1.0 / 60.0);

    assert!(rt.find("desktop/ipc-approval-dialog").is_some());
    assert!(rt.find("desktop/ipc-approve-btn").is_some());
    assert!(rt.find("desktop/ipc-deny-btn").is_some());
    let rendered = painted_texts(&snap).join(" ");
    assert!(rendered.contains("482-917"), "SAS code must be visible");
    assert!(
        rendered.contains("arx CLI (macOS)"),
        "client label must be visible"
    );
    assert_clean_frame(&rt, size, "ipc-approval-modal");

    rt.update(|s, tx| ipc_server::respond_approval(s, false, tx));
    rt.frame(1.0 / 60.0);
    assert!(rt.state.desktop.ipc_approvals.is_empty());
}

#[test]
fn ipc_approval_modal_cannot_be_hijacked_by_competing_request() {
    let size = DEFAULT_WINDOW_SIZE;
    let mut state = AppState::default();
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));

    let legit_id = Uuid::from_bytes([0x41; 16]);
    let rogue_id = Uuid::from_bytes([0x42; 16]);
    let legit_prompt = arxiph_app::desktop_state::IpcApprovalPrompt::for_secret_access(
        legit_id,
        format!("client:{legit_id}"),
        "Legitimate CLI",
        "Generate live TOTP code for \"GitHub\"",
    );
    let rogue_prompt = arxiph_app::desktop_state::IpcApprovalPrompt {
        request_id: rogue_id,
        requester_id: format!("pairing:{rogue_id}"),
        client_label: "Rogue PairStart".to_owned(),
        action_summary: "Pair rogue local client".to_owned(),
        sas_code: Some("999-111".to_owned()),
        offers_user_verification: false,
    };

    // 1. Legitimate prompt arrives first and becomes active.
    rt.update(|s, tx| {
        arxiph_app::desktop::apply_desktop_event(
            s,
            DesktopEvent::IpcApprovalRequested(legit_prompt.clone()),
            0.0,
            tx,
        );
    });
    // 2. Attacker injects a competing PairStart prompt before the user clicks Approve.
    rt.update(|s, tx| {
        arxiph_app::desktop::apply_desktop_event(
            s,
            DesktopEvent::IpcApprovalRequested(rogue_prompt.clone()),
            0.1,
            tx,
        );
    });

    rt.frame(1.0 / 60.0);
    rt.settle_all();
    let snap = rt.frame_snapshot(1.0 / 60.0);
    let rendered = painted_texts(&snap).join(" ");

    // Modal MUST still show the legitimate prompt, NOT the attacker's SAS pairing prompt.
    assert_eq!(rt.state.desktop.ipc_approvals.len(), 2);
    assert_eq!(
        rt.state
            .desktop
            .ipc_approvals
            .current()
            .map(|p| p.request_id),
        Some(legit_id)
    );
    assert!(rendered.contains("Legitimate CLI"));
    assert!(
        !rendered.contains("999-111"),
        "competing PairStart must not replace the active approval modal"
    );

    // 3. Mismatched request_id response MUST be rejected without disturbing the active prompt.
    let mut rogue_resolved = true;
    rt.update(|s, tx| {
        rogue_resolved = ipc_server::respond_approval_for(s, rogue_id, true, tx);
    });
    assert!(!rogue_resolved, "non-active request_id must not resolve");
    assert_eq!(rt.state.desktop.ipc_approvals.len(), 2);

    // 4. Approving the displayed legit_id resolves ONLY legit_id and advances to rogue_id.
    let mut legit_resolved = false;
    rt.update(|s, tx| {
        legit_resolved = ipc_server::respond_approval_for(s, legit_id, true, tx);
    });
    assert!(legit_resolved);
    assert_eq!(rt.state.desktop.ipc_approvals.len(), 1);
    assert_eq!(
        rt.state
            .desktop
            .ipc_approvals
            .current()
            .map(|p| p.request_id),
        Some(rogue_id)
    );

    // 5. Denying the now-active rogue_id drains the queue cleanly.
    rt.update(|s, tx| {
        assert!(ipc_server::respond_approval_for(s, rogue_id, false, tx));
    });
    assert!(rt.state.desktop.ipc_approvals.is_empty());
}

#[test]
fn passkey_uv_approval_requires_typed_master_password_and_only_for_uv_prompts() {
    use arxiph_app::desktop::ipc_approval_uv::respond_approval_verified_for;
    use arxiph_app::desktop_state::{DesktopCommand, IpcApprovalPrompt};
    use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand};

    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut state = AppState::default();
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        cmd_tx,
        WorkerInbox::new(),
    ));
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));

    let totp_id = Uuid::from_bytes([0x51; 16]);
    let passkey_id = Uuid::from_bytes([0x52; 16]);
    let totp_prompt = IpcApprovalPrompt::for_secret_access(
        totp_id,
        format!("client:{totp_id}"),
        "Browser extension",
        "Generate live TOTP code for \"GitHub\"",
    );
    let passkey_prompt = IpcApprovalPrompt::for_secret_access(
        passkey_id,
        format!("client:{passkey_id}"),
        "Browser extension",
        "Sign in with passkey for \"example.com\"",
    )
    .with_user_verification();
    for prompt in [totp_prompt, passkey_prompt] {
        rt.update(move |s, tx| {
            arxiph_app::desktop::apply_desktop_event(
                s,
                DesktopEvent::IpcApprovalRequested(prompt),
                0.0,
                tx,
            );
        });
    }

    // A prompt that does not offer user verification can never be "verified-approved".
    rt.update(|s, tx| {
        s.desktop
            .ipc_uv_password
            .replace_text("hunter2-master".to_owned());
        assert!(!respond_approval_verified_for(s, totp_id, tx));
    });
    assert_eq!(rt.state.desktop.ipc_approvals.len(), 2);
    rt.update(|s, tx| {
        assert!(ipc_server::respond_approval_for(s, totp_id, true, tx));
    });
    // Answering any prompt wipes the master-password buffer.
    assert!(rt.state.desktop.ipc_uv_password.text.is_empty());
    let click_only: Vec<WorkerCommand> = std::iter::from_fn(|| cmd_rx.try_recv().ok()).collect();
    assert!(matches!(
        click_only.as_slice(),
        [WorkerCommand::Desktop(DesktopCommand::RespondIpcApproval { request_id, approved: true })]
            if *request_id == totp_id
    ));

    // Verify & Approve with an empty password is a no-op that keeps the prompt on screen.
    rt.update(|s, tx| {
        assert!(!respond_approval_verified_for(s, passkey_id, tx));
    });
    assert_eq!(
        rt.state
            .desktop
            .ipc_approvals
            .current()
            .map(|p| p.request_id),
        Some(passkey_id)
    );
    assert!(cmd_rx.try_recv().is_err());

    // With a typed password the worker receives the password for verification (it decides UV),
    // the prompt is dismissed, and the buffer is wiped.
    rt.update(|s, tx| {
        s.desktop
            .ipc_uv_password
            .replace_text("hunter2-master".to_owned());
        assert!(respond_approval_verified_for(s, passkey_id, tx));
    });
    assert!(rt.state.desktop.ipc_approvals.is_empty());
    assert!(rt.state.desktop.ipc_uv_password.text.is_empty());
    match cmd_rx.try_recv() {
        Ok(WorkerCommand::Desktop(DesktopCommand::RespondIpcApprovalVerified {
            request_id,
            password,
        })) => {
            assert_eq!(request_id, passkey_id);
            assert_eq!(password.expose_secret(), "hunter2-master");
        }
        other => panic!("expected RespondIpcApprovalVerified, got {other:?}"),
    }
}

#[test]
fn ctap_prompt_bridge_and_lock_screen_modal_flow() {
    let inbox = WorkerInbox::new();
    let bridge = Arc::new(CtapPromptBridge::with_timeout(
        inbox.clone(),
        Duration::from_secs(2),
    ));

    // 1. Touch prompt is non-blocking and emits TouchKey.
    bridge.prompt_touch_sync("arxiph.com");
    let mut events = Vec::new();
    assert!(inbox.drain_into(&mut events));
    assert!(events.iter().any(|e| matches!(
        e,
        WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(p)))
            if matches!(&p.kind, CtapPromptKind::TouchKey { rp_id } if rp_id == "arxiph.com")
    )));

    // 2. Blocking PIN request unblocks cleanly with Zeroizing<String> when submitted.
    {
        let b = Arc::clone(&bridge);
        let worker = std::thread::spawn(move || b.request_pin_sync("arxiph.com", Some(7)));

        let prompt_id = loop {
            events.clear();
            if inbox.drain_into(&mut events)
                && let Some(id) = events.iter().find_map(|e| match e {
                    WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(p)))
                        if matches!(p.kind, CtapPromptKind::EnterPin { .. }) =>
                    {
                        Some(p.prompt_id)
                    }
                    _ => None,
                })
            {
                break id;
            }
            std::thread::sleep(Duration::from_millis(5));
        };

        assert!(bridge.submit_pin(prompt_id, Some(SecretString::from("948271"))));
        let received = worker.join().expect("join pin thread").expect("pin value");
        assert_eq!(received.as_str(), "948271");
    }

    // 3. Discoverable account selection unblocks with chosen index.
    {
        let b = Arc::clone(&bridge);
        let worker = std::thread::spawn(move || {
            b.choose_account_sync(
                "arxiph.com",
                &[
                    "alice@basedatum.dev".to_owned(),
                    "ops@basedatum.dev".to_owned(),
                ],
            )
        });

        let prompt_id = loop {
            events.clear();
            if inbox.drain_into(&mut events)
                && let Some(id) = events.iter().find_map(|e| match e {
                    WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(p)))
                        if matches!(p.kind, CtapPromptKind::ChooseAccount { .. }) =>
                    {
                        Some(p.prompt_id)
                    }
                    _ => None,
                })
            {
                break id;
            }
            std::thread::sleep(Duration::from_millis(5));
        };

        assert!(bridge.select_account(prompt_id, Some(1)));
        let chosen = worker.join().expect("join account thread");
        assert_eq!(chosen, Some(1));
    }

    // 4. Short timeout never deadlocks and returns None cleanly.
    let short_bridge = CtapPromptBridge::with_timeout(inbox.clone(), Duration::from_millis(20));
    assert_eq!(short_bridge.request_pin_sync("arxiph.com", Some(3)), None);

    // 5. Debug redaction and PIN wipe on CtapPromptState.
    let mut pin_state =
        CtapPromptState::new_pin(Uuid::from_bytes([0x55; 16]), "arxiph.com", Some(4));
    pin_state
        .pin_edit
        .replace_text("secret-fido-pin".to_owned());
    let dbg = format!("{pin_state:?}");
    assert!(
        !dbg.contains("secret-fido-pin"),
        "CtapPromptState Debug must redact PIN"
    );
    pin_state.clear_pin();
    assert!(pin_state.pin_edit.text.is_empty());

    // 6. Headless lock screen renders all 3 CTAP prompt variants with 0 warnings / 0 overflows.
    let size = DEFAULT_WINDOW_SIZE;
    let prompts = [
        (
            "ctap-touch",
            CtapPromptState::new_touch(Uuid::from_bytes([1; 16]), "arxiph.com"),
        ),
        (
            "ctap-pin",
            CtapPromptState::new_pin(Uuid::from_bytes([2; 16]), "arxiph.com", Some(2)),
        ),
        (
            "ctap-choose",
            CtapPromptState::new_choose_account(
                Uuid::from_bytes([3; 16]),
                "arxiph.com",
                vec![
                    "Alice Example (alice@basedatum.dev)".to_owned(),
                    "Vault Admin (admin@basedatum.dev)".to_owned(),
                ],
            ),
        ),
    ];

    for (tag, prompt) in prompts {
        let mut state = AppState::default();
        let mut locked = LockedState::default();
        locked.unlocking = true;
        state.session = VaultSession::Locked(locked);
        state.desktop.ctap_prompt = Some(prompt);

        let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(1.0 / 60.0);

        assert!(
            rt.find("lock/ctap-dialog").is_some(),
            "[{tag}] missing lock/ctap-dialog"
        );
        assert!(
            rt.find("ctap/cancel-btn").is_some(),
            "[{tag}] missing ctap/cancel-btn"
        );
        assert_clean_frame(&rt, size, tag);

        rt.update(ctap_prompt::cancel_prompt);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.desktop.ctap_prompt.is_none());
        assert!(rt.state.locked().is_some_and(|l| !l.unlocking));
    }
}
