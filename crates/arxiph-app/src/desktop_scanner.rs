// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop camera scanner for the device-invite join (macOS, Windows, Linux).
//!
//! It plugs into the same [`crate::mobile_bridge`] scanner interface the iOS host uses:
//! [`register`] fills [`MobileHostHooks::open_invite_scanner`] / `on_invite_scan_status`, so
//! Settings **Scan Device Invite** and onboarding **Scan Invite** appear wherever a camera
//! exists, and every QR decoded from a camera frame goes through
//! [`crate::mobile_bridge::submit_scanned_payload`], the entry point the iOS scanner calls (the
//! worker's `InviteScanSubmit`, 4-word check, and join are unchanged). The scanner is registered
//! invite-only, so contacts keep their paste paths on desktop.
//!
//! One scanner thread per session opens the camera (off the UI thread), decodes the newest frame
//! (`arxiph_camera::decode_qr`), submits each new payload, and publishes a small mirrored grey
//! preview into a [`rune::Pixels`] for the panel ([`crate::views::camera_scan`]). The animated
//! invite keeps producing new frames, so the thread keeps submitting until the session ends.
//! The session ends, and the camera is released, when the worker reports the words / join /
//! failure, when the owner cancels or closes the panel, when the vault locks, or when no invite
//! scan is active any more ([`poll`]). Frames live only in memory and are never logged.

use rune::Pixels;

use crate::state::AppState;

/// Why the camera panel cannot scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraProblem {
    /// No camera is connected.
    NoCamera,
    /// Camera access is off for Arxiph.
    PermissionDenied,
    /// Another app holds the camera.
    Busy,
    /// The camera could not be started.
    OpenFailed,
    /// The camera stopped delivering pictures.
    Stalled,
    /// The session ran past [`SESSION_LIMIT_SECS`] and the camera was turned off.
    TimedOut,
}

impl CameraProblem {
    /// One plain line for the panel.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::NoCamera => "No camera was found on this computer.",
            Self::PermissionDenied => PERMISSION_MESSAGE,
            Self::Busy => "The camera is in use by another app. Close that app and try again.",
            Self::OpenFailed => "The camera couldn't be started.",
            Self::Stalled => "The camera stopped sending pictures.",
            Self::TimedOut => "The camera turned off after 5 minutes. Start the scan again.",
        }
    }
}

#[cfg(target_os = "macos")]
const PERMISSION_MESSAGE: &str =
    "Camera access is off for Arxiph. Turn it on in System Settings > Privacy & Security > Camera.";
#[cfg(target_os = "windows")]
const PERMISSION_MESSAGE: &str =
    "Camera access is off. Turn it on in Settings > Privacy & security > Camera.";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const PERMISSION_MESSAGE: &str =
    "Arxiph isn't allowed to use the camera. Check the camera's permissions for your account.";

/// Camera session phase shown by the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CameraScanPhase {
    /// Opening the camera (and, on macOS, waiting for the consent prompt).
    #[default]
    Starting,
    /// Frames are arriving and being decoded.
    Live,
    /// The camera cannot be used; the panel offers a way back.
    Problem(CameraProblem),
}

/// One camera the owner can pick (shown only when there is more than one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraChoice {
    /// Platform device id.
    pub id: String,
    /// Display name.
    pub name: String,
}

/// UI mirror of the desktop camera scanner, rendered by [`crate::views::camera_scan`].
#[derive(Debug, Clone, Default)]
pub struct CameraScanSheet {
    /// The panel is showing.
    pub open: bool,
    /// Camera phase.
    pub phase: CameraScanPhase,
    /// Cameras found for this session (default first).
    pub cameras: Vec<CameraChoice>,
    /// Camera in use (`None` = the default, the first of `cameras`).
    pub selected: Option<String>,
    /// Live preview (mirrored, grey, downscaled); `None` until the first frame.
    pub preview: Option<Pixels>,
    /// Scanner snapshot generation this mirror was copied from.
    generation: u64,
}

/// Camera session cap: the light never stays on indefinitely.
pub const SESSION_LIMIT_SECS: u64 = 300;

/// `true` while an invite scan the camera should feed is running (Settings scan collecting
/// frames, or onboarding Step 2b scanning).
#[must_use]
pub fn invite_scan_active(state: &AppState) -> bool {
    use crate::invite_scan_state::PhoneScanPhase;
    let settings = state
        .unlocked()
        .and_then(|u| u.settings_invite_scan.as_ref())
        .is_some_and(|v| matches!(v.phase, PhoneScanPhase::Idle | PhoneScanPhase::Scanning));
    let onboarding = state.onboarding().is_some_and(|ob| {
        ob.step == crate::onboarding_state::OnboardingStep::JoinDevice
            && ob.scan.phase == PhoneScanPhase::Scanning
    });
    settings || onboarding
}

/// Close the panel from the UI: stop the camera and clear the mirror.
pub fn close_sheet(state: &mut AppState) {
    close();
    state.desktop.camera_scan = CameraScanSheet::default();
}

/// Cancel the scan the panel feeds (the same cancel the Settings / onboarding Cancel buttons
/// run) and close the panel.
pub fn cancel_scan(state: &mut AppState, tx: &mut rune::Tx) {
    if state
        .unlocked()
        .is_some_and(|u| u.settings_invite_scan.is_some())
    {
        state.cancel_settings_invite_scan(tx);
    } else if state.onboarding().is_some() {
        state.cancel_invite_scan(tx);
    }
    close_sheet(state);
}

// ---------------------------------------------------------------------------
// Deterministic scenes
// ---------------------------------------------------------------------------

/// A 480x270 stand-in camera picture: a phone-sized QR on a soft grey room.
fn scene_preview() -> Pixels {
    use arxiph_core::qr::{ErrorCorrection, QrMatrix};
    let (w, h) = (480usize, 270usize);
    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        for x in 0..w {
            let v = u8::try_from(70 + (x * 50) / w + (y * 20) / h).unwrap_or(90);
            rgba.extend_from_slice(&[v, v, v, 255]);
        }
    }
    let payload: Vec<u8> = (0..700u32)
        .map(|i| (i.wrapping_mul(97) % 251) as u8)
        .collect();
    if let Ok(matrix) = QrMatrix::encode(&payload, ErrorCorrection::Low) {
        let n = matrix.size();
        let scale = 2;
        let quiet = 4 * scale;
        let side = n * scale;
        let (left, top) = ((w - side) / 2, (h - side) / 2);
        for y in top - quiet..top + side + quiet {
            for x in left - quiet..left + side + quiet {
                let dark = y >= top
                    && x >= left
                    && y < top + side
                    && x < left + side
                    && matrix.is_dark((y - top) / scale, (x - left) / scale);
                let v = if dark { 24 } else { 232 };
                let i = (y * w + x) * 4;
                rgba[i..i + 3].copy_from_slice(&[v, v, v]);
            }
        }
    }
    Pixels::from_rgba(480, 270, rgba)
}

fn scene_sheet(state: &mut AppState, phase: CameraScanPhase) {
    crate::invite_scan_state::scene_settings_sync_scan_progress(state);
    state.desktop.security.auto_lock_enabled = false;
    if matches!(phase, CameraScanPhase::Problem(_))
        && let Some(scan) = state
            .unlocked_mut()
            .and_then(|u| u.settings_invite_scan.as_mut())
    {
        // The camera never produced a frame: nothing received, no link yet.
        scan.recovered = 0;
        scan.total = 0;
        scan.link = arxiph_store::invite_transfer::LinkState::Idle;
    }
    state.desktop.camera_scan = CameraScanSheet {
        open: true,
        phase,
        cameras: vec![
            CameraChoice {
                id: "builtin".to_owned(),
                name: "FaceTime HD Camera".to_owned(),
            },
            CameraChoice {
                id: "usb".to_owned(),
                name: "USB Webcam".to_owned(),
            },
        ],
        selected: None,
        preview: (phase == CameraScanPhase::Live).then(scene_preview),
        // Same as a scanner that never ran, so `poll` keeps the scene as built.
        generation: 0,
    };
}

/// Scene `settings-sync-scan-camera`: desktop camera panel over Settings > Sync & Devices,
/// live preview, 23 of 54 invite frames, two cameras to pick from.
pub fn scene_settings_sync_scan_camera(state: &mut AppState) {
    scene_sheet(state, CameraScanPhase::Live);
}

/// Scene `settings-sync-scan-camera-denied`: camera access is off for Arxiph.
pub fn scene_settings_sync_scan_camera_denied(state: &mut AppState) {
    scene_sheet(
        state,
        CameraScanPhase::Problem(CameraProblem::PermissionDenied),
    );
}

/// Scene `settings-sync-scan-no-camera`: Scan pressed on a computer without a camera.
pub fn scene_settings_sync_scan_no_camera(state: &mut AppState) {
    scene_sheet(state, CameraScanPhase::Problem(CameraProblem::NoCamera));
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub use imp::{CameraBackend, SystemCamera, register, register_system_camera, set_waker};

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub use imp::{close, poll, select_camera};

/// No desktop camera on this target.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn close() {}

/// No desktop camera on this target: only the auto-close rule applies.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn poll(state: &mut AppState) -> bool {
    if state.desktop.camera_scan.open && !invite_scan_active(state) {
        state.desktop.camera_scan = CameraScanSheet::default();
        return true;
    }
    false
}

/// No desktop camera on this target.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn select_camera(_id: String) {}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use arxiph_camera::{CameraError, CameraInfo, FrameSink, LumaFrame};
    use arxiph_store::invite_transfer::{ScanPhase, ScanStatus};
    use rune::{Pixels, Waker};
    use zeroize::Zeroize;

    use super::{
        CameraChoice, CameraProblem, CameraScanPhase, SESSION_LIMIT_SECS, invite_scan_active,
    };
    use crate::mobile_bridge::{self, MobileHostHooks};
    use crate::state::AppState;

    /// Source of camera devices and frames. [`SystemCamera`] is the real one; tests inject a fake
    /// frame source.
    pub trait CameraBackend: Send + Sync + 'static {
        /// Cameras, default first. Never prompts.
        fn cameras(&self) -> Vec<CameraInfo>;
        /// Start streaming luma frames into `sink`. Dropping the returned guard stops the
        /// stream and releases the device. Called on the scanner thread.
        ///
        /// # Errors
        /// Why the camera cannot be used.
        fn open(
            &self,
            device_id: Option<&str>,
            sink: FrameSink,
        ) -> Result<Box<dyn std::any::Any>, CameraError>;
    }

    /// The OS camera (`arxiph-camera`: AVFoundation, Media Foundation, or V4L2).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct SystemCamera;

    impl CameraBackend for SystemCamera {
        fn cameras(&self) -> Vec<CameraInfo> {
            arxiph_camera::cameras()
        }

        fn open(
            &self,
            device_id: Option<&str>,
            sink: FrameSink,
        ) -> Result<Box<dyn std::any::Any>, CameraError> {
            arxiph_camera::open(device_id, sink).map(|c| Box::new(c) as Box<dyn std::any::Any>)
        }
    }

    const PRESENCE_UNKNOWN: u8 = 0;
    const PRESENCE_YES: u8 = 1;
    const PRESENCE_NO: u8 = 2;

    /// No frame for this long while live: the camera stalled (unplugged, driver wedged).
    const STALL: Duration = Duration::from_secs(8);
    /// Preview refresh interval.
    const PREVIEW_EVERY: Duration = Duration::from_millis(70);
    /// Preview width in pixels.
    const PREVIEW_WIDTH: usize = 480;

    struct Shared {
        open: bool,
        phase: CameraScanPhase,
        cameras: Vec<CameraChoice>,
        selected: Option<String>,
        preview: Option<Pixels>,
    }

    struct Scanner {
        backend: Mutex<Option<Arc<dyn CameraBackend>>>,
        presence: AtomicU8,
        shared: Mutex<Shared>,
        generation: AtomicU64,
        session: Mutex<Option<Arc<Session>>>,
        waker: Mutex<Option<Waker>>,
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    static SCANNER: Scanner = Scanner {
        backend: Mutex::new(None),
        presence: AtomicU8::new(PRESENCE_UNKNOWN),
        shared: Mutex::new(Shared {
            open: false,
            phase: CameraScanPhase::Starting,
            cameras: Vec::new(),
            selected: None,
            preview: None,
        }),
        generation: AtomicU64::new(0),
        session: Mutex::new(None),
        waker: Mutex::new(None),
    };

    fn scanner() -> &'static Scanner {
        &SCANNER
    }

    impl Scanner {
        /// Mutate the UI snapshot and wake the UI so `poll` mirrors it.
        fn publish(&self, f: impl FnOnce(&mut Shared)) {
            {
                let mut shared = lock(&self.shared);
                f(&mut shared);
            }
            self.generation.fetch_add(1, Ordering::AcqRel);
            let wake = lock(&self.waker).clone();
            if let Some(wake) = wake {
                wake();
            }
        }

        /// Publish for `session` only while it is still the current one.
        fn publish_for(&self, session: &Arc<Session>, f: impl FnOnce(&mut Shared)) {
            let current = lock(&self.session)
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, session));
            if current && !session.stopped() {
                self.publish(f);
            }
        }
    }

    /// Newest-frame mailbox between the camera's sink and the scanner thread.
    #[derive(Default)]
    struct Mailbox {
        frame: Vec<u8>,
        width: usize,
        height: usize,
        fresh: bool,
    }

    struct Session {
        stop: AtomicBool,
        mailbox: Mutex<Mailbox>,
        ready: Condvar,
    }

    impl Session {
        fn new() -> Self {
            Self {
                stop: AtomicBool::new(false),
                mailbox: Mutex::new(Mailbox::default()),
                ready: Condvar::new(),
            }
        }

        fn stopped(&self) -> bool {
            self.stop.load(Ordering::Acquire)
        }

        fn stop(&self) {
            self.stop.store(true, Ordering::Release);
            self.ready.notify_all();
        }

        /// Copy the newest camera frame (compacting the row stride).
        fn put(&self, frame: LumaFrame<'_>) {
            if self.stopped() {
                return;
            }
            {
                let mut mb = lock(&self.mailbox);
                let (w, h) = (frame.width(), frame.height());
                mb.frame.clear();
                mb.frame.reserve(w * h);
                for y in 0..h {
                    mb.frame.extend_from_slice(frame.row(y));
                }
                mb.width = w;
                mb.height = h;
                mb.fresh = true;
            }
            self.ready.notify_one();
        }

        /// Swap the newest frame into `out`; `None` after `timeout` without one.
        fn take(&self, out: &mut Vec<u8>, timeout: Duration) -> Option<(usize, usize)> {
            let guard = lock(&self.mailbox);
            let (mut mb, _) = self
                .ready
                .wait_timeout_while(guard, timeout, |mb| !mb.fresh && !self.stopped())
                .unwrap_or_else(PoisonError::into_inner);
            if !mb.fresh || self.stopped() {
                return None;
            }
            mb.fresh = false;
            std::mem::swap(&mut mb.frame, out);
            Some((mb.width, mb.height))
        }

        fn wipe(&self) {
            let mut mb = lock(&self.mailbox);
            mb.frame.zeroize();
            mb.fresh = false;
        }
    }

    /// Install `backend` as the desktop invite scanner: registers the scanner hooks (keeping any
    /// other registered hooks) and probes for a camera in the background so a computer without
    /// one shows no Scan button.
    pub fn register(backend: Arc<dyn CameraBackend>) {
        let s = scanner();
        *lock(&s.backend) = Some(Arc::clone(&backend));
        s.presence.store(PRESENCE_UNKNOWN, Ordering::Release);
        let hooks = mobile_bridge::current_hooks();
        mobile_bridge::register_hooks(MobileHostHooks {
            open_invite_scanner: Some(Arc::new(open_requested)),
            on_invite_scan_status: Some(Arc::new(on_scan_status)),
            invite_scanner_only: true,
            // Unknown until the probe finishes: show the button and explain on press if empty.
            scanner_available: Some(Arc::new(|| {
                scanner().presence.load(Ordering::Acquire) != PRESENCE_NO
            })),
            ..hooks
        });
        let spawned = std::thread::Builder::new()
            .name("arxiph-camera-probe".to_owned())
            .spawn(move || {
                let present = !backend.cameras().is_empty();
                scanner().presence.store(
                    if present { PRESENCE_YES } else { PRESENCE_NO },
                    Ordering::Release,
                );
            });
        drop(spawned);
    }

    /// Register the OS camera ([`SystemCamera`]); called once by the desktop app at launch.
    pub fn register_system_camera() {
        register(Arc::new(SystemCamera));
    }

    /// Rune waker used to mirror scanner changes into the UI.
    pub fn set_waker(waker: Waker) {
        *lock(&scanner().waker) = Some(waker);
    }

    /// `open_invite_scanner` hook: show the panel and start the camera (UI thread; never
    /// blocks).
    fn open_requested() {
        let selected = lock(&scanner().shared).selected.clone();
        start_session(selected);
    }

    /// `on_invite_scan_status` hook (worker thread): the words, the join, or a failure end the
    /// camera session; the Settings / onboarding screen shows the result.
    fn on_scan_status(status: &ScanStatus) {
        if !matches!(status.phase, ScanPhase::Scanning) {
            close();
        }
    }

    /// Pick another camera: restarts the session on it.
    pub fn select_camera(id: String) {
        start_session(Some(id));
    }

    fn start_session(device: Option<String>) {
        let s = scanner();
        let Some(backend) = lock(&s.backend).clone() else {
            return;
        };
        let session = Arc::new(Session::new());
        let previous = lock(&s.session).replace(Arc::clone(&session));
        if let Some(previous) = previous {
            previous.stop();
        }
        s.publish(|shared| {
            shared.open = true;
            shared.phase = CameraScanPhase::Starting;
            shared.selected.clone_from(&device);
            shared.preview = None;
        });
        let thread_session = Arc::clone(&session);
        let spawned = std::thread::Builder::new()
            .name("arxiph-camera-scan".to_owned())
            .spawn(move || run_session(&thread_session, backend.as_ref(), device.as_deref()));
        if spawned.is_err() {
            s.publish(|shared| shared.phase = CameraScanPhase::Problem(CameraProblem::OpenFailed));
        }
    }

    /// Stop the camera session (if any) and hide the panel. Never blocks: the scanner thread
    /// releases the device within one frame.
    pub fn close() {
        let s = scanner();
        let previous = lock(&s.session).take();
        let was_open = lock(&s.shared).open;
        if let Some(previous) = previous {
            previous.stop();
        }
        if was_open || lock(&s.shared).preview.is_some() {
            s.publish(|shared| {
                shared.open = false;
                shared.phase = CameraScanPhase::Starting;
                shared.preview = None;
            });
        }
    }

    const fn problem_for(err: &CameraError) -> CameraProblem {
        match err {
            CameraError::NoCamera => CameraProblem::NoCamera,
            CameraError::PermissionDenied => CameraProblem::PermissionDenied,
            CameraError::Busy => CameraProblem::Busy,
            CameraError::Failed(_) => CameraProblem::OpenFailed,
        }
    }

    fn run_session(session: &Arc<Session>, backend: &dyn CameraBackend, device: Option<&str>) {
        let s = scanner();
        let found = backend.cameras();
        s.presence.store(
            if found.is_empty() {
                PRESENCE_NO
            } else {
                PRESENCE_YES
            },
            Ordering::Release,
        );
        let choices: Vec<CameraChoice> = found
            .into_iter()
            .map(|c| CameraChoice {
                id: c.id,
                name: c.name,
            })
            .collect();
        let empty = choices.is_empty();
        s.publish_for(session, |shared| shared.cameras = choices);
        if session.stopped() {
            return;
        }
        if empty {
            s.publish_for(session, |shared| {
                shared.phase = CameraScanPhase::Problem(CameraProblem::NoCamera);
            });
            return;
        }

        let sink_session = Arc::clone(session);
        let sink: FrameSink = Box::new(move |frame| sink_session.put(frame));
        let guard = match backend.open(device, sink) {
            Ok(guard) => guard,
            Err(err) => {
                let problem = problem_for(&err);
                s.publish_for(session, |shared| {
                    shared.phase = CameraScanPhase::Problem(problem);
                });
                return;
            }
        };
        let preview = Pixels::new();
        let panel_preview = preview.clone();
        s.publish_for(session, |shared| {
            shared.phase = CameraScanPhase::Live;
            shared.preview = Some(panel_preview);
        });

        let problem = scan_frames(session, &preview);
        // Release the device before anything else.
        drop(guard);
        session.wipe();
        preview.set(0, 0, Vec::new());
        if let Some(problem) = problem {
            s.publish_for(session, |shared| {
                shared.phase = CameraScanPhase::Problem(problem);
                shared.preview = None;
            });
        }
    }

    /// Decode frames until the session stops; `Some` when the camera has to be given up.
    fn scan_frames(session: &Session, preview: &Pixels) -> Option<CameraProblem> {
        let started = Instant::now();
        let mut last_frame = Instant::now();
        let mut last_preview: Option<Instant> = None;
        let mut last_payload: Option<Vec<u8>> = None;
        let mut frame = Vec::new();
        let limit = Duration::from_secs(SESSION_LIMIT_SECS);
        let problem = loop {
            let taken = session.take(&mut frame, Duration::from_millis(250));
            if session.stopped() {
                break None;
            }
            if started.elapsed() >= limit {
                break Some(CameraProblem::TimedOut);
            }
            let Some((w, h)) = taken else {
                if last_frame.elapsed() >= STALL {
                    break Some(CameraProblem::Stalled);
                }
                continue;
            };
            last_frame = Instant::now();
            let Some(luma) = LumaFrame::new(w, h, w, &frame) else {
                continue;
            };
            for payload in arxiph_camera::decode_qr(&luma) {
                // A 30 fps camera sees each 10 fps invite frame about three times.
                if last_payload.as_deref() != Some(payload.as_slice()) {
                    let _ = mobile_bridge::submit_scanned_payload(payload.clone());
                    if let Some(mut old) = last_payload.replace(payload) {
                        old.zeroize();
                    }
                }
            }
            if last_preview.is_none_or(|t| t.elapsed() >= PREVIEW_EVERY) {
                last_preview = Some(Instant::now());
                let (pw, ph, rgba) = preview_rgba(&luma, PREVIEW_WIDTH);
                preview.set(pw, ph, rgba);
            }
        };
        frame.zeroize();
        if let Some(mut last) = last_payload {
            last.zeroize();
        }
        problem
    }

    /// Mirrored (selfie view), downscaled grey preview as RGBA.
    fn preview_rgba(frame: &LumaFrame<'_>, max_width: usize) -> (u32, u32, Vec<u8>) {
        let (w, h) = (frame.width(), frame.height());
        let step = w.div_ceil(max_width).max(1);
        let (pw, ph) = (w / step, h / step);
        let mut rgba = Vec::with_capacity(pw * ph * 4);
        for y in 0..ph {
            let row = frame.row(y * step);
            for x in 0..pw {
                let v = row[w - step - x * step];
                rgba.extend_from_slice(&[v, v, v, 255]);
            }
        }
        (
            u32::try_from(pw).unwrap_or(0),
            u32::try_from(ph).unwrap_or(0),
            rgba,
        )
    }

    /// Mirror scanner changes into `state.desktop.camera_scan`, and end the camera session when
    /// no invite scan needs it (cancelled, finished, failed, locked, left the screen). Returns
    /// `true` when visible state changed.
    pub fn poll(state: &mut AppState) -> bool {
        let s = scanner();
        let mut changed = false;
        let generation = s.generation.load(Ordering::Acquire);
        if generation != state.desktop.camera_scan.generation {
            let shared = lock(&s.shared);
            let sheet = &mut state.desktop.camera_scan;
            sheet.generation = generation;
            sheet.open = shared.open;
            sheet.phase = shared.phase;
            sheet.cameras.clone_from(&shared.cameras);
            sheet.selected.clone_from(&shared.selected);
            sheet.preview.clone_from(&shared.preview);
            changed = true;
        }
        if state.desktop.camera_scan.open && !invite_scan_active(state) {
            super::close_sheet(state);
            changed = true;
        }
        changed
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn preview_is_mirrored_and_downscaled() {
            let (w, h) = (960, 4);
            let mut img = vec![0u8; w * h];
            for row in img.chunks_mut(w) {
                row[0] = 200; // left edge bright
            }
            let frame = LumaFrame::new(w, h, w, &img).expect("frame");
            let (pw, ph, rgba) = preview_rgba(&frame, 480);
            assert_eq!((pw, ph), (480, 2));
            // The bright left column lands on the right edge (selfie view).
            assert_eq!(rgba[(479 * 4)..(480 * 4)], [200, 200, 200, 255]);
            assert_eq!(rgba[0..4], [0, 0, 0, 255]);
        }
    }
}
