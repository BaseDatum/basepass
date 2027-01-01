// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UI state for the camera-scanned device invite:
//!
//! - **Desktop** ([`InviteBroadcastView`]): the animated fountain-coded invite QR, its 10 fps
//!   frame clock, and the live phone progress / SAS confirmation reported over the back-channel.
//! - **Phone** ([`PhoneScanView`]): Step 2b scan progress, SAS hand-off, paste-invite entry, and
//!   the secondary "Show this phone's code" device-approval path.

use std::sync::Arc;
use std::time::Duration;

use arxiph_core::invite_qr::FountainEncoder;
use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_store::invite_transfer::{
    ANIMATION_FPS, BroadcastEvent, LinkState, ScanPhase, ScanStatus,
};
use rune::{TextEdit, Tx, WakeKey};

use crate::onboarding_state::{
    OnboardingStage, OnboardingStep, apply_dark_onboarding_theme, scene_onboarding_base,
};
use crate::state::{AppState, VaultSession};

/// Wake key driving the desktop invite QR animation.
pub const INVITE_QR_WAKE_KEY: WakeKey = WakeKey::new(0x4250_494E_5649_0001);

/// Desktop broadcast phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastPhase {
    /// Animating; no phone has connected yet.
    WaitingForPhone,
    /// Animating; a phone is connected and reporting progress.
    Receiving,
    /// The phone verified the invite; compare these words.
    ConfirmSas([String; 4]),
    /// The key was released; the phone is joining.
    Linked,
    /// The owner reported a mismatch.
    Rejected,
}

/// Desktop animated invite QR + back-channel status.
pub struct InviteBroadcastView {
    /// Fountain encoder over the encrypted invite.
    pub encoder: Arc<FountainEncoder>,
    /// Clock time the animation started (set on the first step).
    pub started_at: Option<f64>,
    /// Current 1-based frame sequence number.
    pub seq: u32,
    /// Pre-encoded QR for `seq` (encoded once per frame change, never during view building).
    pub matrix: Option<QrMatrix>,
    /// Phone status.
    pub phase: BroadcastPhase,
    /// Phone-reported recovered fragments.
    pub recovered: usize,
    /// Total fragments.
    pub total: usize,
}

impl InviteBroadcastView {
    /// Start a broadcast view at frame 1.
    #[must_use]
    pub fn new(encoder: Arc<FountainEncoder>) -> Self {
        let total = encoder.fragment_count();
        let mut view = Self {
            encoder,
            started_at: None,
            seq: 1,
            matrix: None,
            phase: BroadcastPhase::WaitingForPhone,
            recovered: 0,
            total,
        };
        view.matrix = view.encode_seq(1);
        view
    }

    fn encode_seq(&self, seq: u32) -> Option<QrMatrix> {
        QrMatrix::encode(&self.encoder.frame(seq), ErrorCorrection::Low).ok()
    }

    /// Show a specific frame (deterministic snapshots and the real-scan check).
    pub fn set_seq(&mut self, seq: u32) {
        self.seq = seq.max(1);
        self.matrix = self.encode_seq(self.seq);
    }

    /// `true` while the QR keeps cycling.
    #[must_use]
    pub fn is_animating(&self) -> bool {
        matches!(
            self.phase,
            BroadcastPhase::WaitingForPhone | BroadcastPhase::Receiving
        )
    }

    /// Advance the frame clock; returns `true` when a new frame is due. Schedules the next wake
    /// only while animating, so an idle or confirmed invite draws nothing.
    pub fn step(&mut self, now: f64, tx: &mut Tx) -> bool {
        if !self.is_animating() {
            tx.cancel_wake(INVITE_QR_WAKE_KEY);
            return false;
        }
        let start = *self.started_at.get_or_insert(now);
        let elapsed = (now - start).max(0.0);
        // Truncation is the frame index; elapsed is bounded by the session lifetime.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let seq = 1 + (elapsed * ANIMATION_FPS) as u32;
        let changed = seq != self.seq;
        if changed {
            self.set_seq(seq);
        }
        let next_at = start + f64::from(seq) / ANIMATION_FPS;
        tx.wake_after_key(
            INVITE_QR_WAKE_KEY,
            Duration::from_secs_f64((next_at - now).max(0.004)),
        );
        changed
    }

    /// Apply a back-channel event.
    pub fn apply(&mut self, ev: &BroadcastEvent) {
        match ev {
            BroadcastEvent::PhoneConnected => {
                if self.phase == BroadcastPhase::WaitingForPhone {
                    self.phase = BroadcastPhase::Receiving;
                }
            }
            BroadcastEvent::Progress { recovered, total } => {
                self.recovered = *recovered;
                self.total = (*total).max(1);
                if self.phase == BroadcastPhase::WaitingForPhone {
                    self.phase = BroadcastPhase::Receiving;
                }
            }
            BroadcastEvent::SasReady { words } => {
                self.recovered = self.total;
                self.phase = BroadcastPhase::ConfirmSas(words.clone());
            }
            BroadcastEvent::PhoneLeft => {
                if self.phase != BroadcastPhase::Linked {
                    self.phase = BroadcastPhase::WaitingForPhone;
                    self.recovered = 0;
                    self.started_at = None;
                }
            }
        }
    }
}

/// Phone-side Step 2b phase.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PhoneScanPhase {
    /// Choosing how to join.
    #[default]
    Idle,
    /// Camera open, collecting frames.
    Scanning,
    /// Invite verified; compare the words and confirm on the other device.
    AwaitingConfirmation([String; 4]),
    /// A Wi-Fi (LAN) pairing code reached the showing device; compare this 6-digit code and
    /// confirm there.
    ConfirmCode(String),
    /// Invite unlocked; joining the account.
    Joining,
    /// Joined.
    Joined,
    /// The attempt failed.
    Failed(String),
}

/// Phone-side Step 2b scan / paste state.
pub struct PhoneScanView {
    /// Current phase.
    pub phase: PhoneScanPhase,
    /// Fragments recovered.
    pub recovered: usize,
    /// Total fragments.
    pub total: usize,
    /// Back-channel state.
    pub link: LinkState,
    /// "Paste invite code" entry (concealed; wiped on drop).
    pub paste_edit: TextEdit,
    /// Secondary path: show this device's own approval QR.
    pub show_device_code: bool,
    /// A camera scanner can take invite scans (iOS native, desktop camera panel).
    pub camera_available: bool,
}

impl Default for PhoneScanView {
    fn default() -> Self {
        Self {
            phase: PhoneScanPhase::Idle,
            recovered: 0,
            total: 0,
            link: LinkState::Idle,
            paste_edit: TextEdit::new(String::new()).secure(),
            show_device_code: false,
            camera_available: crate::mobile_bridge::has_invite_scanner(),
        }
    }
}

impl PhoneScanView {
    /// Apply a worker scan status.
    pub fn apply_status(&mut self, status: &ScanStatus) {
        self.recovered = status.recovered;
        self.total = status.total;
        self.link = status.link.clone();
        self.phase = match &status.phase {
            ScanPhase::Scanning => PhoneScanPhase::Scanning,
            ScanPhase::AwaitingConfirmation { words } => {
                PhoneScanPhase::AwaitingConfirmation(words.clone())
            }
            ScanPhase::Ready => PhoneScanPhase::Joining,
            ScanPhase::Failed(msg) => PhoneScanPhase::Failed(msg.clone()),
        };
    }

    /// Reset to the chooser (keeps the secondary device-code toggle).
    pub fn reset(&mut self) {
        self.phase = PhoneScanPhase::Idle;
        self.recovered = 0;
        self.total = 0;
        self.link = LinkState::Idle;
    }

    /// Wipe the pasted invite text.
    pub fn wipe(&mut self) {
        self.paste_edit.replace_text(String::new());
    }
}

impl Drop for PhoneScanView {
    fn drop(&mut self) {
        self.wipe();
    }
}

// ---------------------------------------------------------------------------
// Deterministic scenes
// ---------------------------------------------------------------------------

fn scene_join(state: &mut AppState, f: impl FnOnce(&mut PhoneScanView)) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::NotStarted;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::JoinDevice;
    ob.scan.camera_available = true;
    f(&mut ob.scan);
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-join-scanning`: camera scan in progress (23 of 54, Mac connected).
pub fn scene_onboarding_join_scanning(state: &mut AppState) {
    scene_join(state, |scan| {
        scan.phase = PhoneScanPhase::Scanning;
        scan.recovered = 23;
        scan.total = 54;
        scan.link = LinkState::Connected;
    });
}

/// Scene `onboarding-join-sas`: invite verified; compare the 4 words with the Mac.
pub fn scene_onboarding_join_sas(state: &mut AppState) {
    scene_join(state, |scan| {
        scan.phase = PhoneScanPhase::AwaitingConfirmation([
            "orbit".to_owned(),
            "velvet".to_owned(),
            "harbor".to_owned(),
            "quiet".to_owned(),
        ]);
        scan.recovered = 54;
        scan.total = 54;
        scan.link = LinkState::Connected;
    });
}

/// Scene `onboarding-join-failed`: the Mac could not be reached.
pub fn scene_onboarding_join_failed(state: &mut AppState) {
    scene_join(state, |scan| {
        scan.phase = PhoneScanPhase::Failed(
            "Can't reach your other device. Put both devices on the same Wi-Fi network.".to_owned(),
        );
    });
}

/// Scene `onboarding-join-device-code`: secondary path showing this device's approval QR.
pub fn scene_onboarding_join_device_code(state: &mut AppState) {
    crate::onboarding_state::scene_onboarding_join(state);
    if let Some(ob) = state.onboarding_mut() {
        ob.scan.show_device_code = true;
    }
}

fn demo_broadcast() -> InviteBroadcastView {
    // Deterministic 39 KB ciphertext-sized payload and a LAN rendezvous block.
    let message: Vec<u8> = (0..38_842u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut rendezvous = vec![0x5a; 32];
    rendezvous.extend_from_slice(&[1, 4, 192, 168, 1, 20, 0xd4, 0x31, 0]);
    let encoder = FountainEncoder::new(
        [0x42; arxiph_core::invite_qr::SESSION_ID_LEN],
        &message,
        arxiph_core::invite_qr::DEFAULT_MAX_FRAGMENT_LEN,
        rendezvous,
    )
    .expect("static demo payload always encodes");
    InviteBroadcastView::new(Arc::new(encoder))
}

fn scene_invite(state: &mut AppState, f: impl FnOnce(&mut InviteBroadcastView)) {
    crate::desktop_state::scene_sync_invite_qr(state);
    if let Some(unlocked) = state.unlocked_mut() {
        let mut view = demo_broadcast();
        f(&mut view);
        unlocked.invite_broadcast = Some(view);
    }
}

fn scene_settings_scan(state: &mut AppState, scan: Option<PhoneScanView>) {
    crate::state::scene_settings_sync_no_vd(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.camera_scanner = true;
        unlocked.settings_invite_scan = scan;
    }
}

fn settings_scan_view(phase: PhoneScanPhase) -> PhoneScanView {
    let mut view = PhoneScanView::default();
    view.phase = phase;
    view.camera_available = true;
    view
}

/// Scene `settings-sync-scan`: Sync & Devices on a phone with a camera: **Scan Device Invite**
/// beside **Create Device Invite**.
pub fn scene_settings_sync_scan(state: &mut AppState) {
    scene_settings_scan(state, None);
}

/// Scene `settings-sync-scan-progress`: Settings scan receiving 23 of 54 frames.
pub fn scene_settings_sync_scan_progress(state: &mut AppState) {
    let mut view = settings_scan_view(PhoneScanPhase::Scanning);
    view.recovered = 23;
    view.total = 54;
    view.link = LinkState::Connected;
    scene_settings_scan(state, Some(view));
}

/// Scene `settings-sync-scan-sas`: Settings scan verified; compare the 4 words.
pub fn scene_settings_sync_scan_sas(state: &mut AppState) {
    let words = ["amber", "falcon", "harbor", "velvet"].map(str::to_owned);
    scene_settings_scan(
        state,
        Some(settings_scan_view(PhoneScanPhase::AwaitingConfirmation(
            words,
        ))),
    );
}

/// Scene `settings-sync-scan-wrong-type`: an unusable code ended the scan with a plain reason.
pub fn scene_settings_sync_scan_wrong_type(state: &mut AppState) {
    scene_settings_scan(
        state,
        Some(settings_scan_view(PhoneScanPhase::Failed(
            "This is a contact security code, not a device invite.".to_owned(),
        ))),
    );
}

/// Scene `settings-sync-lan-code`: a scanned Wi-Fi pairing code reached the showing device;
/// compare the 6-digit code.
pub fn scene_settings_sync_lan_code(state: &mut AppState) {
    scene_settings_scan(
        state,
        Some(settings_scan_view(PhoneScanPhase::ConfirmCode(
            "482913".to_owned(),
        ))),
    );
}

/// Scene `onboarding-join-lan-code`: joining from a scanned Wi-Fi pairing code during setup.
pub fn scene_onboarding_join_lan_code(state: &mut AppState) {
    scene_join(state, |scan| {
        scan.phase = PhoneScanPhase::ConfirmCode("482913".to_owned());
    });
}

/// Scene `sync-invite-animated`: animated invite on frame 17, waiting for the phone.
pub fn scene_sync_invite_animated(state: &mut AppState) {
    scene_invite(state, |v| v.set_seq(17));
}

/// Scene `sync-invite-progress`: phone connected, live progress 31 of 54.
pub fn scene_sync_invite_progress(state: &mut AppState) {
    scene_invite(state, |v| {
        v.set_seq(38);
        v.apply(&BroadcastEvent::PhoneConnected);
        v.apply(&BroadcastEvent::Progress {
            recovered: 31,
            total: 54,
        });
    });
}

/// Scene `sync-invite-sas`: phone finished; compare the 4 words and confirm.
pub fn scene_sync_invite_sas(state: &mut AppState) {
    scene_invite(state, |v| {
        v.apply(&BroadcastEvent::SasReady {
            words: [
                "orbit".to_owned(),
                "velvet".to_owned(),
                "harbor".to_owned(),
                "quiet".to_owned(),
            ],
        });
    });
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    fn status(recovered: usize, total: usize, link: LinkState, phase: ScanPhase) -> ScanStatus {
        ScanStatus {
            recovered,
            total,
            link,
            phase,
        }
    }

    fn words() -> [String; 4] {
        ["orbit", "velvet", "harbor", "quiet"].map(str::to_owned)
    }

    #[test]
    fn joiner_advances_scanned_connecting_words_joining() {
        let mut view = PhoneScanView::default();
        view.apply_status(&status(3, 54, LinkState::Connecting, ScanPhase::Scanning));
        assert_eq!(view.phase, PhoneScanPhase::Scanning);
        assert_eq!((view.recovered, view.total), (3, 54));
        view.apply_status(&status(31, 54, LinkState::Connected, ScanPhase::Scanning));
        assert_eq!(view.link, LinkState::Connected);
        view.apply_status(&status(
            54,
            54,
            LinkState::Connected,
            ScanPhase::AwaitingConfirmation { words: words() },
        ));
        assert_eq!(view.phase, PhoneScanPhase::AwaitingConfirmation(words()));
        view.apply_status(&status(54, 54, LinkState::Connected, ScanPhase::Ready));
        assert_eq!(view.phase, PhoneScanPhase::Joining);
    }

    #[test]
    fn inviter_advances_waiting_receiving_words_and_stays_linked() {
        let mut view = demo_broadcast();
        assert_eq!(view.phase, BroadcastPhase::WaitingForPhone);
        view.apply(&BroadcastEvent::PhoneConnected);
        assert_eq!(view.phase, BroadcastPhase::Receiving);
        view.apply(&BroadcastEvent::Progress {
            recovered: 40,
            total: 54,
        });
        assert_eq!((view.recovered, view.total), (40, 54));
        view.apply(&BroadcastEvent::SasReady { words: words() });
        assert_eq!(view.phase, BroadcastPhase::ConfirmSas(words()));
        assert!(
            !view.is_animating(),
            "the QR stops once the words are shown"
        );
        view.phase = BroadcastPhase::Linked;
        view.apply(&BroadcastEvent::PhoneLeft);
        assert_eq!(
            view.phase,
            BroadcastPhase::Linked,
            "a paired phone leaving keeps Linked"
        );
    }
}
