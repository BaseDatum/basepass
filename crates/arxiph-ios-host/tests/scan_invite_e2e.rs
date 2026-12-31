// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end camera-invite join through the iOS C-ABI scan entry points.
//!
//! A real desktop vault worker (throwaway in-memory keystore, temp vault) runs **Create Device
//! Invite**, which starts the animated fountain-coded broadcast and its back-channel listener.
//! A phone app — configured through `arxiph_ios_rune_configure` exactly as the Swift host does —
//! presses **Scan Invite** and receives the desktop's frames through
//! `arxiph_ios_rune_submit_scanned_qr` (decoded bytes) and
//! `arxiph_ios_rune_submit_scanned_qr_codewords` (raw QR codewords) with gaps, reordering, and
//! duplicates. Both sides must show the same 4-word SAS and live progress; after the desktop
//! confirms, the phone joins the desktop's account.

#![cfg(not(target_os = "ios"))]

mod common;

use std::collections::BTreeSet;
use std::ffi::{CStr, c_char};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use arxiph_app::invite_scan_state::PhoneScanPhase;
use arxiph_app::onboarding_state::{OnboardingStage, OnboardingStep};
use arxiph_app::prepare_mobile_live_state;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_core::invite_qr::FountainEncoder;
use arxiph_crypto::secret::secret_string;
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::invite_transfer::BroadcastEvent;
use arxiph_store::{PrivateBaseProjectConfig, VaultProfile};
use common::{
    CHILD_MARKER, child_container, configure_ios_host, phone_runtime, poll_until, settle,
};

static SCANNER_OPENED: AtomicBool = AtomicBool::new(false);
static MAX_NATIVE_RECOVERED: AtomicU32 = AtomicU32::new(0);
static NATIVE_SAS: Mutex<Option<String>> = Mutex::new(None);

extern "C" fn open_scanner() {
    SCANNER_OPENED.store(true, Ordering::SeqCst);
}

extern "C" fn scan_status(
    recovered: u32,
    _total: u32,
    phase: u32,
    _link: u32,
    text: *const c_char,
) {
    MAX_NATIVE_RECOVERED.fetch_max(recovered, Ordering::SeqCst);
    if phase == 1 && !text.is_null() {
        // SAFETY: the host passes a valid NUL-terminated string for the call's duration.
        let words = unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned();
        if let Ok(mut g) = NATIVE_SAS.lock() {
            *g = Some(words);
        }
    }
}

struct Desktop {
    worker: VaultWorkerHandle,
    inbox: WorkerInbox,
    events: Vec<WorkerEvent>,
}

impl Desktop {
    fn pump(&mut self) {
        let mut evs = Vec::new();
        self.inbox.drain_into(&mut evs);
        self.events.extend(evs);
    }

    fn wait_for(&mut self, timeout: Duration, mut pred: impl FnMut(&WorkerEvent) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.pump();
            if self.events.iter().any(&mut pred) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// QR byte-mode data codewords (Version 10–26 header layout) carrying `payload`, as iOS
/// `CIQRCodeDescriptor.errorCorrectedPayload` delivers them.
fn byte_mode_codewords(payload: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(24 + payload.len() * 8);
    let mut put = |v: u32, n: usize| {
        for i in (0..n).rev() {
            bits.push((v >> i) & 1 == 1);
        }
    };
    put(0b0100, 4);
    put(u32::try_from(payload.len()).expect("len"), 16);
    for b in payload {
        put(u32::from(*b), 8);
    }
    put(0, 4);
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, bit) in bits.iter().enumerate() {
        if *bit {
            out[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    out.extend([0xEC, 0x11]);
    out
}

fn submit_frame(frame: &[u8], as_codewords: bool) {
    if as_codewords {
        let cw = byte_mode_codewords(frame);
        // SAFETY: pointer/length describe a live buffer.
        unsafe {
            arxiph_ios_host::arxiph_ios_rune_submit_scanned_qr_codewords(cw.as_ptr(), cw.len(), 20)
        };
    } else {
        // SAFETY: pointer/length describe a live buffer.
        unsafe { arxiph_ios_host::arxiph_ios_rune_submit_scanned_qr(frame.as_ptr(), frame.len()) };
    }
}

fn run_join() {
    let container = child_container();
    // Desktop: a real vault worker running Create Device Invite.
    let desk_dir = container.join("Desktop");
    std::fs::create_dir_all(&desk_dir).expect("desktop dir");
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("desktop worker");
    let mut desk = Desktop {
        worker,
        inbox,
        events: Vec::new(),
    };
    desk.worker.send(WorkerCommand::OpenVault {
        path: desk_dir.join("personal.db"),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: PrivateBaseProjectConfig::default(),
    });
    assert!(desk.wait_for(Duration::from_secs(20), |e| matches!(
        e,
        WorkerEvent::VaultOpened { .. }
    )));
    desk.worker.send(WorkerCommand::UnlockPassword {
        password: secret_string("Desktop-Invite-Owner-4821!".to_owned()),
        configure_if_unset: true,
    });
    assert!(
        desk.wait_for(Duration::from_secs(30), |e| matches!(
            e,
            WorkerEvent::Unlocked(_)
        )),
        "desktop unlock failed: {:?}",
        desk.events
    );
    desk.worker.send(WorkerCommand::CreateDeviceInvite);
    assert!(
        desk.wait_for(Duration::from_secs(30), |e| matches!(
            e,
            WorkerEvent::InviteBroadcastReady { .. }
        )),
        "desktop broadcast did not start: {:?}",
        desk.events
    );
    let encoder: std::sync::Arc<FountainEncoder> = desk
        .events
        .iter()
        .find_map(|e| match e {
            WorkerEvent::InviteBroadcastReady { encoder } => Some(encoder.clone()),
            _ => None,
        })
        .expect("encoder");
    let k = u32::try_from(encoder.fragment_count()).expect("k");
    eprintln!("desktop invite: {k} fragments per cycle");

    // Phone: configured through the iOS C ABI with a native scanner.
    let db = configure_ios_host(&container, Some(open_scanner), Some(scan_status));
    let mut rt = phone_runtime(prepare_mobile_live_state(db));
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.onboarding()
            .is_some_and(|o| o.step == OnboardingStep::Welcome)
    }));
    rt.click("onboarding/welcome-continue-btn");
    settle(&mut rt);
    rt.click("onboarding/choose-join-btn");
    settle(&mut rt);
    rt.click("onboarding/join-scan-btn");
    settle(&mut rt);
    assert!(
        SCANNER_OPENED.load(Ordering::SeqCst),
        "Scan Invite must open the native scanner"
    );
    assert_eq!(
        rt.state.onboarding().map(|o| o.scan.phase.clone()),
        Some(PhoneScanPhase::Scanning)
    );

    // Camera stream: lose every third systematic frame, read the rest backwards with repeats,
    // then keep reading the endless fountain stream until the phone has everything.
    let mut order: Vec<u32> = (1..=k).filter(|s| s % 3 != 0).rev().collect();
    order.extend([2, 2, 4, 1]);
    order.extend(k + 1..k * 6);
    let mut desktop_progress_seen = BTreeSet::new();
    let mut fed = 0usize;
    let mut decoded_after = None;
    for (i, seq) in order.iter().enumerate() {
        submit_frame(&encoder.frame(*seq), i % 5 == 0);
        fed += 1;
        if fed == 3 {
            // The phone dials the desktop from the first frame's rendezvous block; a real camera
            // needs ~100 ms per frame, so let the back-channel come up before racing ahead.
            assert!(
                poll_until(&mut rt, Duration::from_secs(15), |s| {
                    s.onboarding().is_some_and(|o| {
                        o.scan.link == arxiph_store::invite_transfer::LinkState::Connected
                    })
                }),
                "phone could not reach the desktop: {:?}",
                rt.state.onboarding().map(|o| o.scan.link.clone())
            );
        }
        std::thread::sleep(Duration::from_millis(4));
        rt.update(|s, tx| {
            let now = s.clock + 0.1;
            let _ = s.poll(now, tx);
        });
        desk.pump();
        for e in &desk.events {
            if let WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::Progress {
                recovered, ..
            }) = e
            {
                desktop_progress_seen.insert(*recovered);
            }
        }
        let complete = rt.state.onboarding().is_some_and(|o| {
            o.scan.total > 0 && o.scan.recovered == o.scan.total
                || matches!(o.scan.phase, PhoneScanPhase::AwaitingConfirmation(_))
        });
        if complete {
            decoded_after = Some(fed);
            break;
        }
    }
    assert!(
        poll_until(&mut rt, Duration::from_secs(30), |s| {
            s.onboarding()
                .is_some_and(|o| matches!(o.scan.phase, PhoneScanPhase::AwaitingConfirmation(_)))
        }),
        "phone never verified the invite: {:?}",
        rt.state.onboarding().map(|o| (
            &o.scan.phase,
            o.scan.recovered,
            o.scan.total,
            &o.scan.link
        ))
    );
    eprintln!(
        "phone decoded the invite after {:?} camera reads ({k} systematic frames per cycle, every third lost)",
        decoded_after
    );

    let phone_words = match rt.state.onboarding().map(|o| o.scan.phase.clone()) {
        Some(PhoneScanPhase::AwaitingConfirmation(w)) => w,
        other => panic!("unexpected phone phase {other:?}"),
    };
    assert!(
        desk.wait_for(Duration::from_secs(20), |e| matches!(
            e,
            WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::SasReady { .. })
        )),
        "desktop never showed the SAS"
    );
    let desktop_words = desk
        .events
        .iter()
        .find_map(|e| match e {
            WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::SasReady { words }) => {
                Some(words.clone())
            }
            _ => None,
        })
        .expect("desktop SAS");
    eprintln!("SAS phone={phone_words:?} desktop={desktop_words:?}");
    assert_eq!(
        phone_words, desktop_words,
        "both screens must show the same 4 words"
    );
    assert_eq!(
        NATIVE_SAS.lock().expect("lock").as_deref(),
        Some(phone_words.join(" ").as_str()),
        "native scanner overlay must receive the verified words"
    );
    assert!(
        desk.events.iter().any(|e| matches!(
            e,
            WorkerEvent::InviteBroadcastUpdate(BroadcastEvent::PhoneConnected)
        )),
        "desktop must learn about the phone over the back-channel"
    );
    assert!(
        desktop_progress_seen
            .iter()
            .any(|r| *r > 0 && *r < k as usize),
        "desktop progress bar must receive live partial progress: {desktop_progress_seen:?}"
    );
    assert!(
        MAX_NATIVE_RECOVERED.load(Ordering::SeqCst) > 0,
        "native overlay progress"
    );

    // Owner confirms on the desktop -> key released -> phone joins.
    desk.worker
        .send(WorkerCommand::ConfirmInviteScan { approve: true });
    assert!(desk.wait_for(Duration::from_secs(10), |e| matches!(
        e,
        WorkerEvent::InviteBroadcastConfirmed { approved: true }
    )));
    // The joined phone never opens unlocked: it asks for the account master password, which
    // the desktop shared over sync.
    assert!(
        poll_until(&mut rt, Duration::from_secs(60), |s| s
            .onboarding()
            .is_some_and(|o| {
                o.password_required_only
                    && o.account_password_shared
                    && o.step == OnboardingStep::MasterPassword
            })),
        "phone did not reach 'Enter your master password': {:?}",
        rt.state
            .onboarding()
            .map(|o| (&o.scan.phase, &o.error_message, o.account_password_shared))
    );
    assert!(!rt.state.session.is_unlocked());
    if let Some(ob) = rt.state.onboarding_mut() {
        ob.password_edit
            .replace_text("Desktop-Invite-Owner-4821!".to_owned());
    }
    rt.click("onboarding/create-vault-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(60), |s| s
            .session
            .is_unlocked()),
        "phone did not join: {:?}",
        rt.state
            .onboarding()
            .map(|o| (&o.scan.phase, &o.error_message))
    );
    assert_eq!(rt.state.onboarding_stage, OnboardingStage::Complete);
    eprintln!("phone joined the desktop account");

    common::shutdown(&mut rt);
    desk.worker.send(WorkerCommand::Shutdown);
}

#[test]
fn desktop_invite_scanned_with_gaps_joins_with_matching_sas() {
    if std::env::var_os(CHILD_MARKER).is_some() {
        run_join();
        return;
    }
    let home = tempfile::tempdir().expect("home");
    let home_str = home.path().to_string_lossy().into_owned();
    let out = common::run_isolated_child(
        "desktop_invite_scanned_with_gaps_joins_with_matching_sas",
        &[("HOME", home_str.as_str())],
    );
    assert!(out.contains("phone joined the desktop account"), "{out}");
    println!("{out}");
}
