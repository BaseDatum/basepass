// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! One dedicated, process-lifetime thread for every FIDO2 / CTAP HID operation.
//!
//! On macOS, `hidapi` (reached through `ctap-hid-fido2` and `privatebase_native::ctap`) creates
//! one process-global `IOHIDManager` and schedules it on the run loop of whichever thread first
//! calls `hid_init`. If that thread exits (tokio retires idle `spawn_blocking` threads after its
//! keep-alive), the run loop is freed while the manager stays scheduled on it, and the next
//! `hid_enumerate` from another thread traps inside `CFRunLoopAddSource`.
//!
//! Every security-key call (unlock, enrolment, capability probe, self-test) therefore runs on the
//! single `arxiph-ctap-hid` thread owned here: started once, fed through a channel, never exiting.
//! Nothing HID-related may run on tokio's blocking pool or on any other short-lived thread.
//!
//! Since engine rev 909318aeb Private Base also runs every `hidapi` call on its own persistent
//! `privatebase-hid` thread, so a job here blocks on that thread for each `capabilities` /
//! `create` / `get`, and the `CtapUserInteraction` callbacks (PIN, touch, account choice) run
//! there, not here. This executor stays as defence in depth: it keeps the blocking gate and vault
//! calls off the vault worker's current-thread runtime (which delivers the PIN replies) and
//! serialises Arxiph's ceremonies so one PIN prompt never replaces another. Deadlock rule: a
//! callback may wait only for the vault worker loop, never for this thread or the UI thread, and
//! the UI thread never calls into an authenticator.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;
use std::sync::mpsc;
use std::thread::ThreadId;

/// Name of the dedicated CTAP HID thread.
pub const CTAP_HID_THREAD_NAME: &str = "arxiph-ctap-hid";

type Job = Box<dyn FnOnce() + Send + 'static>;

/// Handle to the process-wide CTAP HID thread. Obtain it with [`ctap_hid_executor`].
#[derive(Debug)]
pub struct CtapHidExecutor {
    jobs: mpsc::Sender<Job>,
    thread_id: ThreadId,
}

/// Error returned when a job submitted to the CTAP HID thread did not produce a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtapHidExecutorError {
    /// The job panicked; the thread caught it and keeps serving later jobs.
    Panicked,
}

impl std::fmt::Display for CtapHidExecutorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Panicked => f.write_str("security key operation panicked"),
        }
    }
}

impl std::error::Error for CtapHidExecutorError {}

/// The process-wide CTAP HID executor, spawning its thread on first use.
///
/// # Panics
///
/// Panics if the OS refuses to spawn the thread on first use.
pub fn ctap_hid_executor() -> &'static CtapHidExecutor {
    &EXECUTOR
}

static EXECUTOR: LazyLock<CtapHidExecutor> = LazyLock::new(|| {
    let (jobs, rx) = mpsc::channel::<Job>();
    let handle = std::thread::Builder::new()
        .name(CTAP_HID_THREAD_NAME.to_owned())
        .spawn(move || {
            // The sender lives in a `static`, so `recv` never fails and the thread never exits.
            while let Ok(job) = rx.recv() {
                // A panicking job must not take the thread (and its run loop) down with it.
                let _ = catch_unwind(AssertUnwindSafe(job));
            }
        })
        .expect("spawn arxiph-ctap-hid thread");
    CtapHidExecutor {
        jobs,
        thread_id: handle.thread().id(),
    }
});

impl CtapHidExecutor {
    /// Thread id of the dedicated CTAP HID thread.
    #[must_use]
    pub fn thread_id(&self) -> ThreadId {
        self.thread_id
    }

    /// Run `f` on the CTAP HID thread and await its result without blocking the caller.
    ///
    /// Jobs run one at a time in submission order. The caller's tokio runtime (if any) is entered
    /// on the HID thread for the duration of `f`, so code that expects a runtime context keeps
    /// working exactly as it did under `spawn_blocking`. `f` must never submit to this executor
    /// and wait for the result: that would deadlock the single thread.
    ///
    /// # Errors
    ///
    /// Returns [`CtapHidExecutorError::Panicked`] if `f` panicked.
    pub async fn run<F, R>(&self, f: F) -> Result<R, CtapHidExecutorError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let runtime = tokio::runtime::Handle::try_current().ok();
        let job: Job = Box::new(move || {
            let _guard = runtime.as_ref().map(tokio::runtime::Handle::enter);
            let _ = tx.send(f());
        });
        // The receiving thread never exits, so sending cannot fail.
        let _ = self.jobs.send(job);
        // A panic inside `f` drops `tx` without sending.
        rx.await.map_err(|_| CtapHidExecutorError::Panicked)
    }
}
