// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop camera scanner (macOS / Windows / Linux) behind Settings > Sync & Devices **Scan
//! Device Invite**:
//! - registering the desktop scanner fills the same scanner hooks the iOS host fills; the Scan
//!   button appears only when a camera exists, and contacts keep their paste paths;
//! - camera frames are QR-decoded and reach the worker as the same `InviteScanSubmit` the iOS
//!   scanner produces (single QR and an animated multi-frame invite, repeats dropped);
//! - Cancel, the worker's verdict, and locking end the session and release the camera;
//! - no camera / access denied show one line and a way back, clipboard join still there.
//!
//! Hermetic: a fake frame source stands in for the camera (no device is opened), commands go to
//! a stub channel, auto-lock is off.

#![forbid(unsafe_code)]
#![cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]

use std::any::Any;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use arxiph_app::desktop_scanner::{self, CameraBackend, CameraProblem, CameraScanPhase};
use arxiph_app::mobile_bridge;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_camera::{CameraError, CameraInfo, FrameSink, LumaFrame};
use arxiph_core::invite_qr::{FountainEncoder, SESSION_ID_LEN};
use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::ExposeSecret;
use arxiph_store::invite_transfer::{ScanPhase, ScanStatus};
use rune::{Env, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

/// The scanner and the host hooks are process-wide: one test at a time.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fake frame source: records the sink the scanner hands over and counts opens / releases.
#[derive(Default)]
struct FakeCamera {
    cameras: Vec<CameraInfo>,
    fail: Option<CameraError>,
    sink: Arc<Mutex<Option<FrameSink>>>,
    opens: AtomicUsize,
    releases: Arc<AtomicUsize>,
}

struct FakeGuard {
    sink: Arc<Mutex<Option<FrameSink>>>,
    releases: Arc<AtomicUsize>,
}

impl Drop for FakeGuard {
    fn drop(&mut self) {
        self.sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.releases.fetch_add(1, Ordering::SeqCst);
    }
}

impl CameraBackend for FakeCamera {
    fn cameras(&self) -> Vec<CameraInfo> {
        self.cameras.clone()
    }

    fn open(&self, _device_id: Option<&str>, sink: FrameSink) -> Result<Box<dyn Any>, CameraError> {
        if let Some(err) = &self.fail {
            return Err(err.clone());
        }
        *self.sink.lock().unwrap_or_else(PoisonError::into_inner) = Some(sink);
        self.opens.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(FakeGuard {
            sink: Arc::clone(&self.sink),
            releases: Arc::clone(&self.releases),
        }))
    }
}

impl FakeCamera {
    fn with_cameras(n: usize) -> Self {
        Self {
            cameras: (0..n)
                .map(|i| CameraInfo {
                    id: format!("cam-{i}"),
                    name: format!("Camera {i}"),
                })
                .collect(),
            ..Self::default()
        }
    }

    fn streaming(&self) -> bool {
        self.sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Deliver one camera frame the way a backend does (on the calling thread).
    fn push(&self, image: &CameraImage) {
        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        let sink = sink.as_mut().expect("camera is streaming");
        sink(LumaFrame::new(image.width, image.height, image.width, &image.luma).expect("frame"));
    }

    fn releases(&self) -> usize {
        self.releases.load(Ordering::SeqCst)
    }
}

/// A camera-like grey picture of one QR symbol.
struct CameraImage {
    width: usize,
    height: usize,
    luma: Vec<u8>,
}

fn camera_image(data: &[u8]) -> CameraImage {
    let matrix = QrMatrix::encode(data, ErrorCorrection::Low).expect("encode QR");
    let scale = 3;
    let n = matrix.size();
    let side = n * scale;
    let (width, height) = (side + 160, side + 100);
    let (left, top) = (80, 50);
    let quiet = 4 * scale;
    let mut luma = vec![0u8; width * height];
    for y in 0..height {
        for x in 0..width {
            let inside = (top - quiet..top + side + quiet).contains(&y)
                && (left - quiet..left + side + quiet).contains(&x);
            let dark = y >= top
                && x >= left
                && y < top + side
                && x < left + side
                && matrix.is_dark((y - top) / scale, (x - left) / scale);
            luma[y * width + x] = if dark {
                25
            } else if inside {
                230
            } else {
                u8::try_from(90 + (x * 40) / width).unwrap_or(90)
            };
        }
    }
    CameraImage {
        width,
        height,
        luma,
    }
}

fn stub_worker() -> (VaultWorkerHandle, UnboundedReceiver<WorkerCommand>) {
    let inbox = WorkerInbox::new();
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    let worker = VaultWorkerHandle::with_command_channel(tx, inbox);
    mobile_bridge::register_active_worker(worker.clone());
    (worker, rx)
}

fn settings_runtime(worker: Option<VaultWorkerHandle>) -> Runtime<AppState> {
    let mut state = AppState::default();
    arxiph_app::state::scene_settings_sync_no_vd(&mut state);
    // The desktop idle auto-lock reads the host's real OS idle time; keep it out of the test.
    state.desktop.security.auto_lock_enabled = false;
    if let Some(worker) = worker {
        state.attach_worker(worker);
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    rt
}

fn shown(rt: &Runtime<AppState>, key: &str) -> bool {
    rt.elements()
        .into_iter()
        .any(|el| !el.exiting && el.key.as_deref() == Some(key))
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Run UI frames until `done` holds.
fn pump_until(
    rt: &mut Runtime<AppState>,
    what: &str,
    mut done: impl FnMut(&Runtime<AppState>) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        rt.frame(1.0 / 60.0);
        if done(rt) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Scan commands received so far (the panel also polls sync status).
fn scan_commands(rx: &mut UnboundedReceiver<WorkerCommand>, out: &mut Vec<WorkerCommand>) {
    while let Ok(cmd) = rx.try_recv() {
        if matches!(
            cmd,
            WorkerCommand::InviteScanBegin { .. }
                | WorkerCommand::InviteScanSubmit { .. }
                | WorkerCommand::InviteScanCancel
        ) {
            out.push(cmd);
        }
    }
}

fn submitted(cmds: &[WorkerCommand]) -> Vec<Vec<u8>> {
    cmds.iter()
        .filter_map(|c| match c {
            WorkerCommand::InviteScanSubmit {
                payload,
                pasted: false,
            } => Some(payload.expose_secret().to_vec()),
            _ => None,
        })
        .collect()
}

/// Wait until the worker received `n` camera submissions.
fn wait_submissions(
    rx: &mut UnboundedReceiver<WorkerCommand>,
    cmds: &mut Vec<WorkerCommand>,
    n: usize,
) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        scan_commands(rx, cmds);
        if submitted(cmds).len() >= n {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {n} submissions"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn start_settings_scan(rt: &mut Runtime<AppState>) {
    rt.update(|_s, tx| tx.scroll_into_view("sync-diag/scan-invite-btn"));
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    rt.click("sync-diag/scan-invite-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.file_dialog().is_none(),
        "desktop Scan Device Invite must open the camera panel directly without a file dialog"
    );
}

fn register_desktop_camera_with_temp_vault(
    backend: Arc<dyn CameraBackend>,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("personal.db");
    mobile_bridge::register_hooks(mobile_bridge::MobileHostHooks {
        vault_path: Some(vault_path.clone()),
        ..mobile_bridge::MobileHostHooks::default()
    });
    desktop_scanner::register(backend);
    (dir, vault_path)
}

fn sheet_phase(rt: &Runtime<AppState>) -> Option<CameraScanPhase> {
    let sheet = &rt.state.desktop.camera_scan;
    sheet.open.then_some(sheet.phase)
}

#[test]
fn settings_scan_button_follows_desktop_camera_presence() {
    let _serial = serial();

    // No camera on this computer: the probe hides the button instead of showing a dead one.
    desktop_scanner::register(Arc::new(FakeCamera::with_cameras(0)));
    wait_until("the empty camera probe", || {
        !mobile_bridge::has_invite_scanner()
    });
    let rt = settings_runtime(None);
    assert!(shown(&rt, "sync-diag/create-invite-btn"));
    assert!(
        !shown(&rt, "sync-diag/scan-invite-btn"),
        "no Scan Device Invite without a camera"
    );
    assert!(
        shown(&rt, "sync-diag/join-invite-btn"),
        "clipboard join stays"
    );

    // A camera: Scan Device Invite sits beside Create Device Invite.
    desktop_scanner::register(Arc::new(FakeCamera::with_cameras(1)));
    wait_until("the camera probe", mobile_bridge::has_invite_scanner);
    let rt = settings_runtime(None);
    assert!(shown(&rt, "sync-diag/scan-invite-btn"));
    assert!(shown(&rt, "sync-diag/join-invite-btn"));
    assert!(
        !mobile_bridge::has_native_scanner(),
        "the desktop scanner is invite-only: contacts keep their paste paths"
    );
    assert!(!mobile_bridge::open_native_scanner());
}

#[test]
fn camera_frames_reach_the_invite_scan_handler_and_cancel_releases_the_camera() {
    let _serial = serial();
    let fake = Arc::new(FakeCamera::with_cameras(2));
    let (vault_dir, default_vault_path) =
        register_desktop_camera_with_temp_vault(Arc::clone(&fake) as Arc<dyn CameraBackend>);
    // Even if a local vault already exists at the default path, starting the scanner must target
    // that single default vault path and never create `personal-2.db`.
    std::fs::write(&default_vault_path, b"existing vault").expect("seed existing vault");
    let (worker, mut rx) = stub_worker();
    let mut rt = settings_runtime(Some(worker));
    let mut cmds = Vec::new();

    start_settings_scan(&mut rt);
    wait_until("the camera to open", || fake.streaming());
    pump_until(&mut rt, "the live panel", |rt| {
        sheet_phase(rt) == Some(CameraScanPhase::Live) && shown(rt, "camera-scan/sheet")
    });
    assert!(shown(&rt, "camera-scan/preview"));
    assert!(
        shown(&rt, "camera-scan/camera-picker"),
        "two cameras: the picker shows"
    );
    assert!(shown(&rt, "camera-scan/cancel-btn"));

    // Single QR: a wrong-type code goes to the worker's invite handler verbatim (its verdict is
    // the existing one-line message).
    let lan = b"privatebase-lan-pair://v1/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".to_vec();
    fake.push(&camera_image(&lan));
    wait_submissions(&mut rx, &mut cmds, 1);

    // Animated invite: every new frame is submitted in order, repeats of a frame are dropped.
    let message: Vec<u8> = (0..1800u32).map(|i| (i * 131 % 256) as u8).collect();
    let encoder =
        FountainEncoder::new([7; SESSION_ID_LEN], &message, 300, vec![1, 2, 3]).expect("encoder");
    let frames: Vec<Vec<u8>> = (1..=4).map(|seq| encoder.frame(seq)).collect();
    for (i, frame) in frames.iter().enumerate() {
        let image = camera_image(frame);
        fake.push(&image);
        wait_submissions(&mut rx, &mut cmds, 2 + i);
        // The camera sees the same displayed frame again before the QR advances.
        fake.push(&image);
        std::thread::sleep(Duration::from_millis(150));
    }
    scan_commands(&mut rx, &mut cmds);
    let mut expected = vec![lan];
    expected.extend(frames);
    assert_eq!(submitted(&cmds), expected);
    match cmds.first() {
        Some(WorkerCommand::InviteScanBegin { join_path }) => {
            assert_eq!(
                join_path, &default_vault_path,
                "desktop Scan Device Invite must target the single default vault path"
            );
        }
        other => panic!("expected InviteScanBegin first, got {other:?}"),
    }
    assert!(
        !vault_dir.path().join("personal-2.db").exists(),
        "must never create a numbered sibling vault file"
    );

    // Cancel ends the scan the panel feeds and releases the camera.
    assert_eq!(fake.releases(), 0);
    rt.click("camera-scan/cancel-btn");
    rt.frame(1.0 / 60.0);
    wait_until("the camera release", || fake.releases() == 1);
    scan_commands(&mut rx, &mut cmds);
    assert!(matches!(cmds.last(), Some(WorkerCommand::InviteScanCancel)));
    pump_until(&mut rt, "the panel to close", |rt| {
        !shown(rt, "camera-scan/sheet")
    });
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.settings_invite_scan.is_none())
    );
    assert!(
        shown(&rt, "sync-diag/scan-invite-btn"),
        "Scan is usable again"
    );
    assert_eq!(fake.opens.load(Ordering::SeqCst), 1);
}

#[test]
fn verified_invite_and_lock_release_the_camera() {
    let _serial = serial();
    let fake = Arc::new(FakeCamera::with_cameras(1));
    let (_vault_dir, _) =
        register_desktop_camera_with_temp_vault(Arc::clone(&fake) as Arc<dyn CameraBackend>);
    let (worker, _rx) = stub_worker();
    let mut rt = settings_runtime(Some(worker));

    // The worker reports the 4 words: the camera turns off (the Settings card shows the words).
    start_settings_scan(&mut rt);
    wait_until("the camera to open", || fake.streaming());
    mobile_bridge::notify_invite_scan(&ScanStatus {
        recovered: 7,
        total: 7,
        phase: ScanPhase::AwaitingConfirmation {
            words: ["amber", "falcon", "harbor", "velvet"].map(str::to_owned),
        },
        ..ScanStatus::default()
    });
    wait_until("the release after the words", || fake.releases() == 1);
    pump_until(&mut rt, "the panel to close", |rt| {
        !shown(rt, "camera-scan/sheet")
    });

    // Locking while scanning releases the camera.
    rt.update(|s, tx| s.cancel_settings_invite_scan(tx));
    start_settings_scan(&mut rt);
    wait_until("the camera to reopen", || fake.streaming());
    rt.update(|s, tx| s.lock(tx));
    wait_until("the release on lock", || fake.releases() == 2);
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.desktop.camera_scan.open);
}

#[test]
fn camera_problems_show_one_line_and_a_way_back() {
    let _serial = serial();
    for (fake, problem) in [
        (
            FakeCamera {
                fail: Some(CameraError::PermissionDenied),
                ..FakeCamera::with_cameras(1)
            },
            CameraProblem::PermissionDenied,
        ),
        (
            FakeCamera {
                fail: Some(CameraError::Busy),
                ..FakeCamera::with_cameras(1)
            },
            CameraProblem::Busy,
        ),
        // The camera vanished after the presence probe said there was one.
        (FakeCamera::with_cameras(0), CameraProblem::NoCamera),
    ] {
        let (_vault_dir, _) = register_desktop_camera_with_temp_vault(Arc::new(fake));
        let (worker, mut rx) = stub_worker();
        let mut rt = settings_runtime(Some(worker));
        // For the vanished-camera case the probe may already have seen 0 cameras; simulate the
        // button still being visible when the camera disappeared between probe and click.
        if let Some(u) = rt.state.unlocked_mut() {
            u.camera_scanner = true;
        }
        rt.frame(1.0 / 60.0);
        start_settings_scan(&mut rt);
        pump_until(&mut rt, "the camera problem", |rt| {
            sheet_phase(rt) == Some(CameraScanPhase::Problem(problem))
                && shown(rt, "camera-scan/problem-callout")
        });
        assert!(!shown(&rt, "camera-scan/preview"));
        assert!(shown(&rt, "camera-scan/problem-hint"));
        assert!(
            shown(&rt, "sync-diag/join-invite-btn"),
            "clipboard join stays"
        );

        rt.click("camera-scan/cancel-btn");
        pump_until(&mut rt, "the way back", |rt| {
            !shown(rt, "camera-scan/sheet")
        });
        let mut cmds = Vec::new();
        scan_commands(&mut rx, &mut cmds);
        assert!(matches!(cmds.last(), Some(WorkerCommand::InviteScanCancel)));
        assert!(
            rt.state
                .unlocked()
                .is_some_and(|u| u.settings_invite_scan.is_none())
        );
    }
}
