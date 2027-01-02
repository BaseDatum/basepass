// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests for the macOS hidapi run-loop crash: every CTAP HID call must run on the one
//! long-lived `arxiph-ctap-hid` thread, never on tokio's blocking pool. No real HID is touched.
//!
//! Also the deadlock guard for Private Base's `privatebase-hid` thread (engine 909318aeb): PIN /
//! touch callbacks run on that thread while every other authenticator call queues behind them.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::ThreadId;
use std::time::Duration;

use arxiph_app::desktop::ctap_prompt::{CtapPromptBridge, DiagnosticPasskeyAuthenticator};
use arxiph_app::desktop::hid_executor::{
    CTAP_HID_THREAD_NAME, CtapHidExecutorError, ctap_hid_executor,
};
use arxiph_app::desktop_state::{CtapPromptKind, DesktopEvent};
use arxiph_app::worker::{WorkerEvent, WorkerInbox};
use arxiph_crypto::secret::secret_string;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::KeyGate;
use privatebase::sync_engine::hosted_auth::{
    PasskeyAuthenticator, PasskeyCapabilities, PasskeyError, PrfSupport,
};

/// Fake security key recording which thread every HID-reaching call arrived on.
#[derive(Default)]
struct RecordingAuthenticator {
    probes: AtomicUsize,
    threads: Mutex<Vec<(ThreadId, Option<String>)>>,
}

impl RecordingAuthenticator {
    fn record(&self) {
        let current = std::thread::current();
        self.threads
            .lock()
            .unwrap()
            .push((current.id(), current.name().map(str::to_owned)));
    }
}

impl PasskeyAuthenticator for RecordingAuthenticator {
    fn capabilities(&self) -> PasskeyCapabilities {
        self.probes.fetch_add(1, Ordering::SeqCst);
        self.record();
        PasskeyCapabilities {
            available: true,
            prf: PrfSupport::Supported,
        }
    }
    fn create(&self, _request_json: &str) -> Result<String, PasskeyError> {
        self.record();
        Err(PasskeyError::Cancelled)
    }
    fn get(&self, _request_json: &str) -> Result<String, PasskeyError> {
        self.record();
        Err(PasskeyError::Cancelled)
    }
}

/// The crashing path: `PasskeyPrfKeyGate::is_available` -> `capabilities` (a full HID enumerate).
fn gate_availability_probe(fake: Arc<RecordingAuthenticator>) -> bool {
    let auth: Arc<dyn PasskeyAuthenticator> = Arc::new(DiagnosticPasskeyAuthenticator::new(fake));
    privatebase::PasskeyPrfKeyGate::new(
        "arxiph-fido2",
        "FIDO2 Hardware Security Key",
        "arxiph.com",
        auth,
    )
    .expect("construct gate")
    .is_available()
}

#[test]
fn ctap_hid_calls_stay_on_one_thread_across_blocking_pool_keep_alive() {
    const KEEP_ALIVE: Duration = Duration::from_millis(50);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_keep_alive(KEEP_ALIVE)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let fake = Arc::new(RecordingAuthenticator::default());
    let executor = ctap_hid_executor();
    runtime.block_on(async {
        let first = executor
            .run({
                let fake = Arc::clone(&fake);
                move || gate_availability_probe(fake)
            })
            .await
            .expect("first unlock attempt");
        assert!(first);

        // Let tokio retire every idle blocking thread (the ones that used to own hidapi's run loop).
        let pool_thread = tokio::task::spawn_blocking(|| std::thread::current().id())
            .await
            .expect("blocking task");
        tokio::time::sleep(KEEP_ALIVE * 8).await;

        let second = executor
            .run({
                let fake = Arc::clone(&fake);
                move || gate_availability_probe(fake)
            })
            .await
            .expect("second unlock attempt");
        assert!(second);
        assert_ne!(pool_thread, executor.thread_id());
    });

    let threads = fake.threads.lock().unwrap().clone();
    assert_eq!(
        threads.len(),
        2,
        "each attempt probes capabilities once: {threads:?}"
    );
    for (id, name) in &threads {
        assert_eq!(*id, executor.thread_id());
        assert_eq!(name.as_deref(), Some(CTAP_HID_THREAD_NAME));
    }
    // The same process-wide thread serves every runtime and every later caller.
    assert_eq!(ctap_hid_executor().thread_id(), executor.thread_id());
}

#[test]
fn ctap_hid_thread_survives_a_panicking_job() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let executor = ctap_hid_executor();
    runtime.block_on(async {
        let err = executor
            .run(|| -> () { panic!("simulated CTAP driver panic") })
            .await
            .expect_err("panic must surface as an error");
        assert_eq!(err, CtapHidExecutorError::Panicked);

        let after = executor
            .run(|| std::thread::current().id())
            .await
            .expect("thread still serving jobs");
        assert_eq!(after, executor.thread_id());
    });
}

#[test]
fn ctap_hid_jobs_see_the_callers_tokio_runtime() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let has_runtime = runtime.block_on(async {
        ctap_hid_executor()
            .run(|| tokio::runtime::Handle::try_current().is_ok())
            .await
            .expect("job result")
    });
    assert!(
        has_runtime,
        "code that ran under spawn_blocking expects a runtime context"
    );
}

#[test]
fn diagnostic_authenticator_probes_hid_once_per_ceremony() {
    let fake = Arc::new(RecordingAuthenticator::default());
    let diag =
        DiagnosticPasskeyAuthenticator::new(Arc::clone(&fake) as Arc<dyn PasskeyAuthenticator>);
    assert!(diag.capabilities().available);
    assert!(diag.capabilities().available);
    assert_eq!(fake.probes.load(Ordering::SeqCst), 1);

    // The next ceremony builds a fresh wrapper and re-probes, so a newly plugged key is seen.
    let next =
        DiagnosticPasskeyAuthenticator::new(Arc::clone(&fake) as Arc<dyn PasskeyAuthenticator>);
    assert!(next.capabilities().available);
    assert_eq!(fake.probes.load(Ordering::SeqCst), 2);
}

type HidJob = Box<dyn FnOnce() + Send + 'static>;

/// Stand-in for Private Base's `privatebase-hid` thread: one thread that never exits runs every
/// authenticator call one at a time, callers block on the reply, and the ceremony's
/// `CtapUserInteraction` callbacks run on it.
struct FakeEngineHidThread {
    jobs: mpsc::Sender<HidJob>,
    thread_id: ThreadId,
}

impl FakeEngineHidThread {
    fn spawn() -> Arc<Self> {
        let (jobs, rx) = mpsc::channel::<HidJob>();
        let handle = std::thread::Builder::new()
            .name("fake-privatebase-hid".to_owned())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job();
                }
            })
            .expect("spawn fake HID thread");
        Arc::new(Self {
            jobs,
            thread_id: handle.thread().id(),
        })
    }

    fn run<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::sync_channel(1);
        self.jobs
            .send(Box::new(move || {
                let _ = tx.send(job());
            }))
            .expect("fake HID thread alive");
        rx.recv().expect("fake HID job replied")
    }
}

const PIN_RP_ID: &str = "arxiph.com";
const PIN_CREDENTIAL_ID: &[u8] = b"fake-hmac-secret-credential";
const PIN: &str = "4321";

/// Ceremony state shared by every handle onto the fake key.
struct PinKeyState {
    bridge: Arc<CtapPromptBridge>,
    pins: Mutex<Vec<String>>,
    ceremony_threads: Mutex<Vec<ThreadId>>,
}

impl PinKeyState {
    /// `get` on the HID thread: ask for the PIN through Arxiph's prompt bridge (the production
    /// `CtapUserInteraction::request_pin`), then the touch prompt, then answer with a
    /// reproducible `hmac-secret` output.
    fn get(&self, request_json: &str) -> Result<String, PasskeyError> {
        self.ceremony_threads
            .lock()
            .unwrap()
            .push(std::thread::current().id());
        let pin = self
            .bridge
            .request_pin_sync(PIN_RP_ID, Some(8))
            .ok_or(PasskeyError::Cancelled)?;
        self.pins.lock().unwrap().push(pin.as_str().to_owned());
        self.bridge.prompt_touch_sync(PIN_RP_ID);

        let req: serde_json::Value = serde_json::from_str(request_json)
            .map_err(|_| PasskeyError::Failed("invalid get json".to_owned()))?;
        let eval_first = req["extensions"]["prf"]["eval"]["first"]
            .as_str()
            .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
            .ok_or_else(|| PasskeyError::Failed("missing prf eval.first".to_owned()))?;
        let prf = blake3::keyed_hash(&[7; 32], &eval_first);
        let id = URL_SAFE_NO_PAD.encode(PIN_CREDENTIAL_ID);
        Ok(serde_json::json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"),
                "authenticatorData": URL_SAFE_NO_PAD.encode([0u8; 37]),
                "signature": URL_SAFE_NO_PAD.encode([0u8; 64]),
            },
            "clientExtensionResults": { "prf": { "results": { "first": URL_SAFE_NO_PAD.encode(prf.as_bytes()) } } },
        })
        .to_string())
    }
}

/// Fake PIN-protected security key with the engine's threading: every call runs on the shared
/// [`FakeEngineHidThread`].
struct PinGatedKey {
    hid: Arc<FakeEngineHidThread>,
    state: Arc<PinKeyState>,
    probes_started: AtomicUsize,
    probe_threads: Arc<Mutex<Vec<ThreadId>>>,
}

impl PinGatedKey {
    fn new(hid: &Arc<FakeEngineHidThread>, state: &Arc<PinKeyState>) -> Arc<Self> {
        Arc::new(Self {
            hid: Arc::clone(hid),
            state: Arc::clone(state),
            probes_started: AtomicUsize::new(0),
            probe_threads: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn gate(self: &Arc<Self>) -> privatebase::PasskeyPrfKeyGate {
        let auth: Arc<dyn PasskeyAuthenticator> = Arc::new(DiagnosticPasskeyAuthenticator::new(
            Arc::clone(self) as Arc<dyn PasskeyAuthenticator>,
        ));
        privatebase::PasskeyPrfKeyGate::new(
            "arxiph-fido2",
            "FIDO2 Hardware Security Key",
            PIN_RP_ID,
            auth,
        )
        .expect("construct gate")
    }
}

impl PasskeyAuthenticator for PinGatedKey {
    fn capabilities(&self) -> PasskeyCapabilities {
        self.probes_started.fetch_add(1, Ordering::SeqCst);
        let threads = Arc::clone(&self.probe_threads);
        self.hid.run(move || {
            threads.lock().unwrap().push(std::thread::current().id());
            PasskeyCapabilities {
                available: true,
                prf: PrfSupport::Supported,
            }
        })
    }
    fn create(&self, _request_json: &str) -> Result<String, PasskeyError> {
        Err(PasskeyError::Unsupported("not used".to_owned()))
    }
    fn get(&self, request_json: &str) -> Result<String, PasskeyError> {
        let state = Arc::clone(&self.state);
        let request_json = request_json.to_owned();
        self.hid.run(move || state.get(&request_json))
    }
}

/// What the simulated Rune UI thread observed and did.
struct UiReport {
    pins_answered: usize,
    probe_while_pin_pending: Option<bool>,
}

/// Engine 909318aeb deadlock guard. Enrolment and unlock run as production does (an
/// `arxiph-ctap-hid` job blocking on the engine HID thread), so every PIN prompt is a callback on
/// the HID thread waiting for the UI. While the first PIN is pending, another task asks "is a key
/// available?" both straight at the authenticator (queued behind the ceremony on the HID thread)
/// and through the Arxiph executor (queued behind the ceremony job). The UI thread only drains
/// events and answers; it never calls into the authenticator. Everything must finish.
#[test]
fn pin_prompt_answered_by_ui_thread_while_another_task_probes_availability() {
    const DEADLINE: Duration = Duration::from_secs(30);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let inbox = WorkerInbox::new();
    // Longer than the deadline, so a deadlock fails this test instead of timing the PIN out.
    let bridge = Arc::new(CtapPromptBridge::with_timeout(inbox.clone(), DEADLINE * 4));
    let hid = FakeEngineHidThread::spawn();
    let state = Arc::new(PinKeyState {
        bridge: Arc::clone(&bridge),
        pins: Mutex::new(Vec::new()),
        ceremony_threads: Mutex::new(Vec::new()),
    });
    let ceremony_key = PinGatedKey::new(&hid, &state);
    let side_probe_key = PinGatedKey::new(&hid, &state);
    let executor_probe_key = PinGatedKey::new(&hid, &state);

    let (done_tx, done_rx) = mpsc::channel();
    let ui_stop = Arc::new(AtomicBool::new(false));
    let ui = {
        let inbox = inbox.clone();
        let bridge = Arc::clone(&bridge);
        let side_probe_key = Arc::clone(&side_probe_key);
        let executor_probe_key = Arc::clone(&executor_probe_key);
        let runtime_handle = runtime.handle().clone();
        let stop = Arc::clone(&ui_stop);
        std::thread::Builder::new()
            .name("simulated-rune-ui".to_owned())
            .spawn(move || {
                let mut pins_answered = 0;
                let mut side_probe = None;
                let mut executor_probe = None;
                while !stop.load(Ordering::SeqCst) {
                    let mut events = Vec::new();
                    if !inbox.drain_into(&mut events) {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    for event in events {
                        let WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(prompt))) =
                            event
                        else {
                            continue;
                        };
                        if !matches!(prompt.kind, CtapPromptKind::EnterPin { .. }) {
                            continue;
                        }
                        if side_probe.is_none() {
                            // Another task probes while this PIN is pending: directly on the
                            // authenticator and through the Arxiph executor. The UI thread only
                            // starts them; it never waits on either.
                            let key = Arc::clone(&side_probe_key);
                            side_probe =
                                Some(std::thread::spawn(move || key.gate().is_available()));
                            let key = Arc::clone(&executor_probe_key);
                            executor_probe = Some(runtime_handle.spawn(async move {
                                ctap_hid_executor()
                                    .run(move || key.gate().is_available())
                                    .await
                            }));
                            // Answer only once the direct probe is queued on the HID thread.
                            while side_probe_key.probes_started.load(Ordering::SeqCst) == 0 {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        assert!(
                            bridge
                                .submit_pin(prompt.prompt_id, Some(secret_string(PIN.to_owned()))),
                            "the ceremony is waiting for this PIN"
                        );
                        pins_answered += 1;
                    }
                }
                let probe_while_pin_pending = side_probe.map(|h| h.join().expect("side probe"));
                let executor_probe = executor_probe.map(|task| {
                    runtime_handle
                        .block_on(task)
                        .expect("executor probe task")
                        .expect("executor probe job")
                });
                assert_eq!(executor_probe, Some(true), "executor-side probe finished");
                UiReport {
                    pins_answered,
                    probe_while_pin_pending,
                }
            })
            .expect("spawn simulated UI thread")
    };

    let gate = ceremony_key.gate();
    runtime.spawn(async move {
        let outcome = ctap_hid_executor()
            .run(move || {
                let enrolled = gate
                    .enroll_secret("deadlock-slot")
                    .map_err(|e| e.to_string())?;
                let unlocked = gate
                    .unlock_secret("deadlock-slot", &enrolled.metadata)
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(*enrolled.secret == *unlocked)
            })
            .await;
        let _ = done_tx.send(outcome);
    });

    let outcome = done_rx
        .recv_timeout(DEADLINE)
        .expect("deadlock: security-key ceremony did not finish while the UI answered the PIN");
    ui_stop.store(true, Ordering::SeqCst);
    let report = ui.join().expect("simulated UI thread");

    assert!(
        outcome.expect("HID job").expect("enrol then unlock"),
        "unlock reproduces the enrolled secret"
    );
    // Enrolment runs two ceremonies and unlock one; each asked the UI for the PIN once.
    assert_eq!(report.pins_answered, 3);
    assert_eq!(*state.pins.lock().unwrap(), vec![PIN.to_owned(); 3]);
    assert_eq!(report.probe_while_pin_pending, Some(true));
    // Ceremonies, and with them every PIN callback, and every probe ran on the HID thread.
    let ceremony_threads = state.ceremony_threads.lock().unwrap().clone();
    assert_eq!(ceremony_threads.len(), 3);
    assert!(ceremony_threads.iter().all(|id| *id == hid.thread_id));
    for key in [&ceremony_key, &side_probe_key, &executor_probe_key] {
        let probes = key.probe_threads.lock().unwrap().clone();
        assert!(!probes.is_empty());
        assert!(probes.iter().all(|id| *id == hid.thread_id));
    }
}
