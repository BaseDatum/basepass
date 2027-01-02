// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests for the macOS hidapi run-loop crash: every CTAP HID call must run on the one
//! long-lived `arxiph-ctap-hid` thread, never on tokio's blocking pool. No real HID is touched.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use arxiph_app::desktop::ctap_prompt::DiagnosticPasskeyAuthenticator;
use arxiph_app::desktop::hid_executor::{
    CTAP_HID_THREAD_NAME, CtapHidExecutorError, ctap_hid_executor,
};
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
