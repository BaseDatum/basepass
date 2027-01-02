// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deferred, batched, continuous background draining for parked updates.
//!
//! Private Base has two distinct parked-update queues:
//! 1. **Disk-spooled encrypted batches** (`<db_path>.privatebase-parked/*.orchpk2`, written while
//!    locked in `ReceiveAndPark` mode). Private Base's `VaultedDatabase::reopen()` drains this
//!    directory synchronously inside `unlock_with_*`, which blocks unlock proportionally to the
//!    backlog size, and never retries while unlocked if a batch fails transiently or arrives
//!    during a stop race.
//! 2. **SQLite-level parked remote changes** (`_privatebase_parked`, written when remote changes
//!    arrive for an unregistered table or before merge-rule declarations converge). Without a
//!    background drainer, eligible rows only replayed on open/unlock or when manually refreshing
//!    Sync settings for link tables.
//!
//! This module:
//! - Atomically stages `<db_path>.privatebase-parked` into `<db_path>.privatebase-parked-deferred/`
//!   in O(1) (`fs::rename`) right before unlock so `reopen()` returns immediately without
//!   synchronously draining the backlog (restoring cleanly if unlock fails).
//! - Runs a continuous background drainer whenever the vault is unlocked, applying parked
//!   `.orchpk2` batches in small FIFO batches (`PARK_DRAIN_BATCH_SIZE`) with full PQ/AEAD/M05
//!   verification (`privatebase::sync_engine::park_responder::apply_parked_batch`) and yielding
//!   between batches so UI reads/writes never stall.
//! - Continuously heals lazily created Private Base link tables and replays eligible
//!   `_privatebase_parked` rows in the background while unlocked and sync is running, backing off
//!   instead of stalling permanently on transient errors.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::sync_engine::app_lock::{
    PARK_ENTRY_FILE_EXT_V2, ParkCapExceededReason, ParkState, ParkStatusEvent, ParkStatusEventKind,
    ParkStatusListener, ParkStatusSnapshot, ParkStatusSubscription, ParkStatusTracker, ParkStore,
};
use privatebase::sync_engine::error_codes;
use privatebase::sync_engine::live::{ChangeOrigin, TableSet};
use privatebase::sync_engine::park_responder::apply_parked_batch;
use privatebase::sync_engine::{ReconcileFeed, SyncedDatabase};
use privatebase::{PrivateBase, SyncEngineError};
use tokio::sync::{Notify, broadcast};

use crate::search::InMemorySearchIndex;
use crate::util::system_now_ms;
use crate::watch::ItemChangeEvent;

/// Sidecar suffix for the O(1) deferred-drain staging directory alongside `<db_path>`.
pub const DEFERRED_PARK_DIR_SUFFIX: &str = ".privatebase-parked-deferred";

/// Maximum `.orchpk2` parked batches verified and applied per background slice before yielding
/// back to the runtime so UI reads/writes stay responsive.
pub const PARK_DRAIN_BATCH_SIZE: usize = 8;

/// Brief yield between consecutive background drain batches so interactive SQLite reads can
/// acquire the connection mutex without waiting for the whole backlog.
const INTER_BATCH_YIELD: Duration = Duration::from_millis(2);

/// Periodic check interval while the vault is unlocked and sync is running.
const SYNC_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Initial transient-error retry backoff (doubles up to `MAX_ERROR_BACKOFF`).
const INITIAL_ERROR_BACKOFF: Duration = Duration::from_millis(250);

/// Maximum transient-error retry backoff.
const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(5);

/// Monotonic slot counter to guarantee unique, strictly FIFO-ordered staging slot names.
static NEXT_STAGE_SLOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Derive the sibling deferred-drain directory for a Private Base park directory
/// (`<db_path>.privatebase-parked` -> `<db_path>.privatebase-parked-deferred`).
#[must_use]
pub fn deferred_park_dir_for(park_dir: &Path) -> PathBuf {
    let mut os = park_dir.as_os_str().to_os_string();
    os.push("-deferred");
    PathBuf::from(os)
}

/// Handle returned by [`ParkDrainCoordinator::stage_for_unlock`] so an unlock attempt that fails
/// (wrong password, cancelled biometric, etc.) restores the staged park directory in O(1).
pub(crate) struct StagedParkSlot {
    park_dir: PathBuf,
    slot_dir: PathBuf,
    committed: bool,
}

impl StagedParkSlot {
    /// Keep the staged slot in the deferred queue so the background drainer applies it after
    /// unlock returns.
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }

    /// Restore the staged slot back to `park_dir` after a failed unlock.
    pub(crate) fn restore(mut self, coordinator: &ParkDrainCoordinator) {
        self.committed = true;
        coordinator.restore_staged_slot(&self.park_dir, &self.slot_dir);
    }
}

impl Drop for StagedParkSlot {
    fn drop(&mut self) {
        if !self.committed {
            // Best-effort restore on early return or panic before explicit commit/restore.
            if !self.park_dir.exists() && self.slot_dir.exists() {
                let _ = fs::rename(&self.slot_dir, &self.park_dir);
            }
        }
    }
}

enum DrainTaskHandle {
    Tokio(tokio::task::JoinHandle<()>),
    Thread(std::thread::JoinHandle<()>),
}

/// Listener that wakes the background drainer whenever Private Base's `ParkStatusTracker` reports
/// a change (for example, a batch parked during a stop race or `NeedsSnapshot` state update).
struct ParkWakeListener {
    wake: Arc<Notify>,
}

impl ParkStatusListener for ParkWakeListener {
    fn on_park_status_change(&self, event: ParkStatusEvent) {
        if matches!(
            event.kind,
            ParkStatusEventKind::BatchParked | ParkStatusEventKind::Error
        ) {
            self.wake.notify_one();
        }
    }
}

/// Per-vault coordinator managing O(1) unlock staging and continuous batched background draining.
pub(crate) struct ParkDrainCoordinator {
    pb: Weak<PrivateBase>,
    park_dir: PathBuf,
    deferred_dir: PathBuf,
    search_index: Arc<RwLock<InMemorySearchIndex>>,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
    revision: Arc<AtomicU64>,
    setup_required: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
    stage_lock: Arc<Mutex<()>>,
    runtime_handle: Option<tokio::runtime::Handle>,
    task: Mutex<Option<DrainTaskHandle>>,
    _park_sub: Option<ParkStatusSubscription>,
}

impl ParkDrainCoordinator {
    pub(crate) fn new(
        pb: &Arc<PrivateBase>,
        search_index: Arc<RwLock<InMemorySearchIndex>>,
        changes_tx: broadcast::Sender<ItemChangeEvent>,
        revision: Arc<AtomicU64>,
        setup_required: Arc<AtomicBool>,
    ) -> Self {
        let park_dir = pb.lock_controller().park_store().dir().to_path_buf();
        let deferred_dir = deferred_park_dir_for(&park_dir);
        let wake = Arc::new(Notify::new());
        let park_sub = pb.subscribe_park_status(Arc::new(ParkWakeListener {
            wake: Arc::clone(&wake),
        }));
        // Only retain a multi-threaded Tokio runtime handle (a temporary `current_thread` runtime
        // built inside FFI's `run_on_pq_stack` is dropped once open returns).
        let runtime_handle = tokio::runtime::Handle::try_current()
            .ok()
            .filter(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);

        Self {
            pb: Arc::downgrade(pb),
            park_dir,
            deferred_dir,
            search_index,
            changes_tx,
            revision,
            setup_required,
            draining: Arc::new(AtomicBool::new(false)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            wake,
            stage_lock: Arc::new(Mutex::new(())),
            runtime_handle,
            task: Mutex::new(None),
            _park_sub: Some(park_sub),
        }
    }

    /// Stage `<db_path>.privatebase-parked` out of Private Base's synchronous `reopen()` drain
    /// path in O(1) via `fs::rename` if any `.orchpk2` batch files are queued.
    ///
    /// Leaves empty / `needs_snapshot`-only park directories untouched so Private Base's built-in
    /// snapshot fallback triggers immediately on reopen.
    pub(crate) fn stage_for_unlock(&self) -> Option<StagedParkSlot> {
        let _guard = self
            .stage_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !dir_has_parked_batch_files(&self.park_dir) {
            return None;
        }
        if let Err(err) = ensure_private_dir(&self.deferred_dir) {
            tracing::warn!(error = %err, "failed to create deferred park drain directory");
            return None;
        }
        let seq = NEXT_STAGE_SLOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let slot_name = format!(
            "slot-{:020}-{:012}-{}",
            system_now_ms(),
            seq,
            std::process::id()
        );
        let slot_dir = self.deferred_dir.join(slot_name);
        match fs::rename(&self.park_dir, &slot_dir) {
            Ok(()) => Some(StagedParkSlot {
                park_dir: self.park_dir.clone(),
                slot_dir,
                committed: false,
            }),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not stage park store off unlock path; falling back to inline drain"
                );
                None
            }
        }
    }

    fn restore_staged_slot(&self, park_dir: &Path, slot_dir: &Path) {
        let _guard = self
            .stage_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !slot_dir.exists() {
            return;
        }
        if !park_dir.exists() {
            if let Err(err) = fs::rename(slot_dir, park_dir) {
                tracing::warn!(error = %err, "failed to restore staged park store after failed unlock");
            }
            let _ = fs::remove_dir(&self.deferred_dir);
        }
        // If `ParkFetchService` recreated `park_dir` while unlock was in progress, keeping
        // `slot_dir` inside `deferred_dir` preserves every batch safely; `park_status()` counts
        // both and the next unlock drains both in FIFO order.
    }

    /// Combine Private Base's live [`ParkStatusSnapshot`] with any batches staged in
    /// `<db_path>.privatebase-parked-deferred/`.
    pub(crate) fn park_status(&self, mut base: ParkStatusSnapshot) -> ParkStatusSnapshot {
        let (deferred_count, deferred_bytes) = self.deferred_backlog_stats();
        if deferred_count > 0 {
            // Read live-store files directly instead of adding onto `base.parked_count`, because
            // our background drainer publishes the combined total to `ParkStatusTracker` on each
            // `DrainProgress` event (adding would double-count deferred batches mid-drain).
            let (live_count, live_bytes) = count_parked_files_in_dir(&self.park_dir);
            base.parked_count = live_count.saturating_add(deferred_count);
            base.parked_bytes = live_bytes.saturating_add(deferred_bytes);
            let is_locked = self.pb.upgrade().is_none_or(|pb| pb.is_locked());
            if !is_locked {
                base.draining = true;
                if !base.needs_snapshot {
                    base.state = ParkState::Draining;
                }
            }
        } else if self.draining.load(Ordering::Acquire) {
            base.draining = true;
            if !base.needs_snapshot && base.parked_count > 0 {
                base.state = ParkState::Draining;
            }
        }
        base
    }

    /// Count `.orchpk2` files and total bytes currently queued across all staged slots.
    pub(crate) fn deferred_backlog_stats(&self) -> (u64, u64) {
        let _guard = self
            .stage_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        count_deferred_batches(&self.deferred_dir)
    }

    /// Ensure the continuous background drainer task is running and wake it immediately.
    pub(crate) fn trigger(&self) {
        if self.stop_flag.load(Ordering::Acquire) {
            return;
        }
        self.ensure_started();
        self.wake.notify_one();
    }

    /// Stop the background drainer promptly (called on Drop when async awaiting is not possible).
    pub(crate) fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        self.wake.notify_one();
        let handle = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(DrainTaskHandle::Tokio(jh)) = handle {
            jh.abort();
        }
    }

    /// Stop the background drainer and wait for any in-flight drain slice to exit and drop its
    /// upgraded `Arc<PrivateBase>` handle before vault close calls `Arc::try_unwrap`.
    pub(crate) async fn stop_and_wait(&self) {
        self.stop_flag.store(true, Ordering::Release);
        self.wake.notify_one();
        let handle = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match handle {
            Some(DrainTaskHandle::Tokio(mut jh)) => {
                if tokio::time::timeout(Duration::from_secs(5), &mut jh)
                    .await
                    .is_err()
                {
                    jh.abort();
                    let _ = jh.await;
                }
            }
            Some(DrainTaskHandle::Thread(th)) => {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = th.join();
                })
                .await;
            }
            None => {}
        }
    }

    fn ensure_started(&self) {
        let mut guard = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(DrainTaskHandle::Tokio(jh)) = guard.as_ref()
            && !jh.is_finished()
        {
            return;
        }
        if let Some(DrainTaskHandle::Thread(th)) = guard.as_ref()
            && !th.is_finished()
        {
            return;
        }

        let ctx = DrainLoopContext {
            pb: self.pb.clone(),
            deferred_dir: self.deferred_dir.clone(),
            search_index: Arc::clone(&self.search_index),
            changes_tx: self.changes_tx.clone(),
            revision: Arc::clone(&self.revision),
            setup_required: Arc::clone(&self.setup_required),
            draining: Arc::clone(&self.draining),
            stop_flag: Arc::clone(&self.stop_flag),
            wake: Arc::clone(&self.wake),
            stage_lock: Arc::clone(&self.stage_lock),
        };

        let rt = self.runtime_handle.clone().or_else(|| {
            tokio::runtime::Handle::try_current()
                .ok()
                .filter(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        });

        if let Some(rt) = rt {
            let jh = rt.spawn(async move {
                run_tokio_drain_loop(ctx).await;
            });
            *guard = Some(DrainTaskHandle::Tokio(jh));
        } else {
            let spawn_res = std::thread::Builder::new()
                .name("arxiph-park-drain".to_owned())
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                    {
                        rt.block_on(run_local_drain_loop(ctx));
                    }
                });
            if let Ok(th) = spawn_res {
                *guard = Some(DrainTaskHandle::Thread(th));
            }
        }
    }
}

impl Drop for ParkDrainCoordinator {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
struct DrainLoopContext {
    pb: Weak<PrivateBase>,
    deferred_dir: PathBuf,
    search_index: Arc<RwLock<InMemorySearchIndex>>,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
    revision: Arc<AtomicU64>,
    setup_required: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
    stage_lock: Arc<Mutex<()>>,
}

/// Snapshot of `_privatebase_parked` table state used to avoid busy-looping when only genuinely
/// un-replayable rows (e.g. `NeedsUpdate` from a newer app version) remain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SqliteParkedFingerprint {
    row_count: i64,
    max_park_seq: i64,
    synced_tables_count: i64,
}

#[derive(Clone, Copy, Debug)]
struct DrainStepResult {
    applied_disk_batches: u64,
    replayed_sqlite_rows: usize,
    more_disk_batches: bool,
    had_transient_error: bool,
    sqlite_noop_fingerprint: Option<SqliteParkedFingerprint>,
    sync_running: bool,
    is_locked: bool,
}

async fn run_tokio_drain_loop(ctx: DrainLoopContext) {
    let mut backoff = INITIAL_ERROR_BACKOFF;
    let mut last_sqlite_noop: Option<SqliteParkedFingerprint> = None;

    while !ctx.stop_flag.load(Ordering::Acquire) {
        let Some(pb) = ctx.pb.upgrade() else {
            break;
        };

        if pb.is_locked() || ctx.setup_required.load(Ordering::Acquire) {
            drop(pb);
            ctx.draining.store(false, Ordering::Release);
            last_sqlite_noop = None;
            ctx.wake.notified().await;
            continue;
        }

        let step_ctx = ctx.clone();
        let prev_noop = last_sqlite_noop;
        let step_res =
            tokio::task::spawn_blocking(move || run_one_drain_slice(&step_ctx, &pb, prev_noop))
                .await;

        let Ok(step) = step_res else {
            ctx.draining.store(false, Ordering::Release);
            break;
        };

        if step.applied_disk_batches > 0 || step.replayed_sqlite_rows > 0 {
            last_sqlite_noop = None;
            backoff = INITIAL_ERROR_BACKOFF;
            notify_vault_mutated(&ctx);
        } else {
            last_sqlite_noop = step.sqlite_noop_fingerprint;
        }

        if step.is_locked {
            ctx.draining.store(false, Ordering::Release);
            continue;
        }

        if step.had_transient_error {
            ctx.draining.store(false, Ordering::Release);
            let wait = backoff;
            backoff = (backoff.saturating_mul(2)).min(MAX_ERROR_BACKOFF);
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = ctx.wake.notified() => {
                    backoff = INITIAL_ERROR_BACKOFF;
                }
            }
            continue;
        }

        if step.more_disk_batches || step.replayed_sqlite_rows > 0 {
            tokio::select! {
                () = tokio::time::sleep(INTER_BATCH_YIELD) => {}
                () = ctx.wake.notified() => {}
            }
            continue;
        }

        ctx.draining.store(false, Ordering::Release);
        if step.sync_running {
            tokio::select! {
                () = tokio::time::sleep(SYNC_POLL_INTERVAL) => {}
                () = ctx.wake.notified() => {}
            }
        } else {
            ctx.wake.notified().await;
        }
    }

    ctx.draining.store(false, Ordering::Release);
}

async fn run_local_drain_loop(ctx: DrainLoopContext) {
    let mut backoff = INITIAL_ERROR_BACKOFF;
    let mut last_sqlite_noop: Option<SqliteParkedFingerprint> = None;

    while !ctx.stop_flag.load(Ordering::Acquire) {
        let Some(pb) = ctx.pb.upgrade() else {
            break;
        };

        if pb.is_locked() || ctx.setup_required.load(Ordering::Acquire) {
            drop(pb);
            ctx.draining.store(false, Ordering::Release);
            last_sqlite_noop = None;
            ctx.wake.notified().await;
            continue;
        }

        let step = run_one_drain_slice(&ctx, &pb, last_sqlite_noop);
        drop(pb);

        if step.applied_disk_batches > 0 || step.replayed_sqlite_rows > 0 {
            last_sqlite_noop = None;
            backoff = INITIAL_ERROR_BACKOFF;
            notify_vault_mutated(&ctx);
        } else {
            last_sqlite_noop = step.sqlite_noop_fingerprint;
        }

        if step.is_locked {
            ctx.draining.store(false, Ordering::Release);
            continue;
        }

        if step.had_transient_error {
            ctx.draining.store(false, Ordering::Release);
            let wait = backoff;
            backoff = (backoff.saturating_mul(2)).min(MAX_ERROR_BACKOFF);
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = ctx.wake.notified() => {
                    backoff = INITIAL_ERROR_BACKOFF;
                }
            }
            continue;
        }

        if step.more_disk_batches || step.replayed_sqlite_rows > 0 {
            tokio::select! {
                () = tokio::time::sleep(INTER_BATCH_YIELD) => {}
                () = ctx.wake.notified() => {}
            }
            continue;
        }

        ctx.draining.store(false, Ordering::Release);
        if step.sync_running {
            tokio::select! {
                () = tokio::time::sleep(SYNC_POLL_INTERVAL) => {}
                () = ctx.wake.notified() => {}
            }
        } else {
            ctx.wake.notified().await;
        }
    }

    ctx.draining.store(false, Ordering::Release);
}

fn notify_vault_mutated(ctx: &DrainLoopContext) {
    {
        let mut idx = ctx
            .search_index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.mark_dirty();
    }
    let rev = ctx.revision.fetch_add(1, Ordering::AcqRel) + 1;
    let _ = ctx
        .changes_tx
        .send(ItemChangeEvent::ItemsChanged { revision: rev });
}

fn is_sync_running(pb: &PrivateBase) -> bool {
    #[cfg(feature = "sync")]
    {
        pb.is_sync_running()
    }
    #[cfg(not(feature = "sync"))]
    {
        let _ = pb;
        false
    }
}

fn run_one_drain_slice(
    ctx: &DrainLoopContext,
    pb: &PrivateBase,
    last_sqlite_noop: Option<SqliteParkedFingerprint>,
) -> DrainStepResult {
    let sync_running = is_sync_running(pb);
    if pb.is_locked() || ctx.setup_required.load(Ordering::Acquire) {
        return DrainStepResult {
            applied_disk_batches: 0,
            replayed_sqlite_rows: 0,
            more_disk_batches: false,
            had_transient_error: false,
            sqlite_noop_fingerprint: None,
            sync_running,
            is_locked: true,
        };
    }

    let db = match pb.database() {
        Ok(db) => db,
        Err(SyncEngineError::DatabaseLocked(_)) => {
            return DrainStepResult {
                applied_disk_batches: 0,
                replayed_sqlite_rows: 0,
                more_disk_batches: false,
                had_transient_error: false,
                sqlite_noop_fingerprint: None,
                sync_running,
                is_locked: true,
            };
        }
        Err(err) => {
            tracing::debug!(error = %err, "background park drain skipped: database unavailable");
            return DrainStepResult {
                applied_disk_batches: 0,
                replayed_sqlite_rows: 0,
                more_disk_batches: false,
                had_transient_error: true,
                sqlite_noop_fingerprint: None,
                sync_running,
                is_locked: false,
            };
        }
    };

    // Phase 1: Drain disk-spooled `.orchpk2` batches (deferred slots first in FIFO order, then
    // any residual batches in Private Base's live park store).
    let disk_outcome = drain_disk_park_slice(ctx, pb, &db);

    if disk_outcome.is_locked || ctx.stop_flag.load(Ordering::Acquire) {
        return DrainStepResult {
            applied_disk_batches: disk_outcome.applied,
            replayed_sqlite_rows: 0,
            more_disk_batches: false,
            had_transient_error: false,
            sqlite_noop_fingerprint: None,
            sync_running,
            is_locked: disk_outcome.is_locked,
        };
    }

    // Phase 2: Replay eligible SQLite `_privatebase_parked` rows (heals lazily registered link
    // tables and replays newly eligible schema/rule-converged rows without blocking unlock).
    let (replayed_sqlite_rows, sqlite_noop_fingerprint, sqlite_transient_err) =
        drain_sqlite_parked_rows(&db, last_sqlite_noop);

    DrainStepResult {
        applied_disk_batches: disk_outcome.applied,
        replayed_sqlite_rows,
        more_disk_batches: disk_outcome.more_remaining,
        had_transient_error: disk_outcome.had_transient_error || sqlite_transient_err,
        sqlite_noop_fingerprint,
        sync_running,
        is_locked: false,
    }
}

struct DiskSliceOutcome {
    applied: u64,
    more_remaining: bool,
    had_transient_error: bool,
    is_locked: bool,
}

fn drain_disk_park_slice(
    ctx: &DrainLoopContext,
    pb: &PrivateBase,
    db: &Arc<SyncedDatabase>,
) -> DiskSliceOutcome {
    let controller = pb.lock_controller();
    let live_store = controller.park_store();
    let tracker = controller.park_status_tracker();
    let park_cfg = controller.park_config();
    let db_id = pb.database_id();

    let mut candidate_stores: Vec<(Arc<ParkStore>, bool)> = Vec::new();
    {
        let _guard = ctx
            .stage_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slot_dir in list_deferred_slot_dirs(&ctx.deferred_dir) {
            candidate_stores.push((
                Arc::new(ParkStore::new(slot_dir, db_id, park_cfg.clone())),
                true,
            ));
        }
    }
    if dir_has_parked_batch_files(live_store.dir()) {
        candidate_stores.push((Arc::clone(&live_store), false));
    }

    if candidate_stores.is_empty() {
        return DiskSliceOutcome {
            applied: 0,
            more_remaining: false,
            had_transient_error: false,
            is_locked: false,
        };
    }

    ctx.draining.store(true, Ordering::Release);
    let now_ms = system_now_ms();
    let key_ring = db.key_ring();
    let mut applied_in_slice: u64 = 0;

    for (store, is_deferred_slot) in &candidate_stores {
        if applied_in_slice >= PARK_DRAIN_BATCH_SIZE as u64 {
            break;
        }
        if pb.is_locked() || ctx.stop_flag.load(Ordering::Acquire) {
            return DiskSliceOutcome {
                applied: applied_in_slice,
                more_remaining: true,
                had_transient_error: false,
                is_locked: pb.is_locked(),
            };
        }

        match store.check_age_cap(now_ms) {
            Ok(true) => {
                propagate_needs_snapshot(
                    &live_store,
                    &tracker,
                    ParkCapExceededReason::AgeCapExceeded,
                    None,
                    now_ms,
                );
                if *is_deferred_slot {
                    cleanup_slot_dir(store, &ctx.deferred_dir, &ctx.stage_lock);
                }
                continue;
            }
            Ok(false) => {}
            Err(err) if is_park_corruption_error(&err) => {
                handle_corrupt_slot(
                    store,
                    &live_store,
                    &tracker,
                    *is_deferred_slot,
                    &ctx.deferred_dir,
                    &ctx.stage_lock,
                    now_ms,
                );
                continue;
            }
            Err(err) => {
                tracing::warn!(error = %err, "transient error checking park age cap");
                return DiskSliceOutcome {
                    applied: applied_in_slice,
                    more_remaining: true,
                    had_transient_error: true,
                    is_locked: false,
                };
            }
        }

        let (_, _, meta) = match store.inspect() {
            Ok(inspected) => inspected,
            Err(err) if is_park_corruption_error(&err) => {
                handle_corrupt_slot(
                    store,
                    &live_store,
                    &tracker,
                    *is_deferred_slot,
                    &ctx.deferred_dir,
                    &ctx.stage_lock,
                    now_ms,
                );
                continue;
            }
            Err(err) => {
                tracing::warn!(error = %err, "transient error inspecting park store");
                return DiskSliceOutcome {
                    applied: applied_in_slice,
                    more_remaining: true,
                    had_transient_error: true,
                    is_locked: false,
                };
            }
        };

        if meta.needs_snapshot {
            let reason = meta
                .cap_exceeded_reason
                .unwrap_or(ParkCapExceededReason::SizeCapExceeded);
            propagate_needs_snapshot(&live_store, &tracker, reason, None, now_ms);
            if *is_deferred_slot {
                cleanup_slot_dir(store, &ctx.deferred_dir, &ctx.stage_lock);
            }
            continue;
        }

        let paths = match store.list_batch_paths_fifo() {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(error = %err, "transient error listing parked batches");
                return DiskSliceOutcome {
                    applied: applied_in_slice,
                    more_remaining: true,
                    had_transient_error: true,
                    is_locked: false,
                };
            }
        };

        if paths.is_empty() {
            if *is_deferred_slot {
                cleanup_slot_dir(store, &ctx.deferred_dir, &ctx.stage_lock);
            } else {
                let _ = store.clear_after_drain();
            }
            continue;
        }

        let mut last_applied_per_sender: std::collections::BTreeMap<
            privatebase::sync_engine::DeviceId,
            u64,
        > = std::collections::BTreeMap::new();

        for path in &paths {
            if applied_in_slice >= PARK_DRAIN_BATCH_SIZE as u64 {
                break;
            }
            if pb.is_locked() || ctx.stop_flag.load(Ordering::Acquire) {
                for (dev, seq) in &last_applied_per_sender {
                    let _ = store.record_applied(*dev, *seq);
                }
                return DiskSliceOutcome {
                    applied: applied_in_slice,
                    more_remaining: true,
                    had_transient_error: false,
                    is_locked: pb.is_locked(),
                };
            }

            let record = match store.read_batch_file(path) {
                Ok(rec) => rec,
                Err(err) if is_park_corruption_error(&err) => {
                    handle_corrupt_slot(
                        store,
                        &live_store,
                        &tracker,
                        *is_deferred_slot,
                        &ctx.deferred_dir,
                        &ctx.stage_lock,
                        now_ms,
                    );
                    break;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "transient error reading parked batch file");
                    return DiskSliceOutcome {
                        applied: applied_in_slice,
                        more_remaining: true,
                        had_transient_error: true,
                        is_locked: false,
                    };
                }
            };

            match apply_parked_batch(
                db.as_ref(),
                key_ring.as_ref(),
                record.source_device_id,
                &record.session_header_bytes,
                &record.sealed_batch_bytes,
            ) {
                Ok(_tx_count) => {}
                Err(SyncEngineError::DatabaseLocked(_)) => {
                    for (dev, seq) in &last_applied_per_sender {
                        let _ = store.record_applied(*dev, *seq);
                    }
                    return DiskSliceOutcome {
                        applied: applied_in_slice,
                        more_remaining: true,
                        had_transient_error: false,
                        is_locked: true,
                    };
                }
                Err(err) if is_park_corruption_error(&err) => {
                    handle_corrupt_slot(
                        store,
                        &live_store,
                        &tracker,
                        *is_deferred_slot,
                        &ctx.deferred_dir,
                        &ctx.stage_lock,
                        now_ms,
                    );
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        batch_seq = record.batch_seq,
                        "transient error applying parked batch; will retry in background"
                    );
                    tracker.update_and_emit(ParkStatusEventKind::Error, system_now_ms(), |s| {
                        s.draining = false;
                        s.last_error_code = Some(error_codes::PARK_DRAIN_FAILED);
                    });
                    return DiskSliceOutcome {
                        applied: applied_in_slice,
                        more_remaining: true,
                        had_transient_error: true,
                        is_locked: false,
                    };
                }
            }

            last_applied_per_sender
                .entry(record.source_device_id)
                .and_modify(|s| *s = (*s).max(record.batch_seq))
                .or_insert(record.batch_seq);

            if let Err(err) = fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %err, "transient error removing applied parked batch");
                return DiskSliceOutcome {
                    applied: applied_in_slice,
                    more_remaining: true,
                    had_transient_error: true,
                    is_locked: false,
                };
            }

            applied_in_slice = applied_in_slice.saturating_add(1);
        }

        // Persist the applied frontier once per slice (instead of fsyncing twice per file), and
        // clean up the slot directory as soon as all its `.orchpk2` files are drained.
        if !dir_has_parked_batch_files(store.dir()) {
            if *is_deferred_slot {
                cleanup_slot_dir(store, &ctx.deferred_dir, &ctx.stage_lock);
            } else {
                let _ = store.clear_after_drain();
            }
        } else {
            for (dev, seq) in &last_applied_per_sender {
                let _ = store.record_applied(*dev, *seq);
            }
        }
    }

    let (rem_deferred_count, rem_deferred_bytes) = {
        let _guard = ctx
            .stage_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        count_deferred_batches(&ctx.deferred_dir)
    };
    let (rem_live_count, rem_live_bytes) = live_store
        .inspect()
        .map(|(c, b, _)| (c, b))
        .unwrap_or((0, 0));
    let total_remaining = rem_deferred_count.saturating_add(rem_live_count);
    let total_bytes = rem_deferred_bytes.saturating_add(rem_live_bytes);

    if applied_in_slice > 0 {
        let event_kind = if total_remaining == 0 {
            ParkStatusEventKind::DrainCompleted
        } else {
            ParkStatusEventKind::DrainProgress
        };
        tracker.update_and_emit(event_kind, system_now_ms(), |s| {
            s.parked_count = total_remaining;
            s.parked_bytes = total_bytes;
            s.drained_count = s.drained_count.saturating_add(applied_in_slice);
            if total_remaining == 0 {
                s.state = ParkState::Inactive;
                s.draining = false;
                s.oldest_parked_at_unix_ms = None;
                s.needs_snapshot = false;
                s.cap_exceeded_reason = None;
            } else {
                s.state = ParkState::Draining;
                s.draining = true;
            }
        });
    }

    DiskSliceOutcome {
        applied: applied_in_slice,
        more_remaining: total_remaining > 0,
        had_transient_error: false,
        is_locked: false,
    }
}

fn drain_sqlite_parked_rows(
    db: &Arc<SyncedDatabase>,
    last_noop: Option<SqliteParkedFingerprint>,
) -> (usize, Option<SqliteParkedFingerprint>, bool) {
    let fingerprint = match read_sqlite_parked_fingerprint(db) {
        Ok(Some(fp)) => fp,
        Ok(None) => return (0, None, false),
        Err(SyncEngineError::DatabaseLocked(_)) => return (0, None, false),
        Err(err) => {
            tracing::debug!(error = %err, "failed to probe _privatebase_parked");
            return (0, last_noop, true);
        }
    };

    if last_noop == Some(fingerprint) {
        return (0, last_noop, false);
    }

    let before_count = fingerprint.row_count;
    #[cfg_attr(not(feature = "sync"), allow(unused_mut))]
    let mut had_heal_err = false;

    // Ensure Private Base's lazily created link tables exist before replaying so parked link
    // rows self-heal in the background without ever touching the unlock path.
    #[cfg(feature = "sync")]
    {
        match db.with_connection(|conn| {
            privatebase::sync_engine::links::apply_hooks::heal_parked(conn)?;
            Ok(())
        }) {
            Ok(()) => {}
            Err(SyncEngineError::DatabaseLocked(_)) => return (0, None, false),
            Err(err) => {
                tracing::warn!(error = %err, "transient error healing parked link tables");
                had_heal_err = true;
            }
        }
        match crate::schema::ensure_private_base_link_tables(db) {
            Ok(()) => {}
            Err(crate::StoreError::Locked) => return (0, None, false),
            Err(err) => {
                tracing::warn!(error = %err, "transient error ensuring Private Base link tables");
                had_heal_err = true;
            }
        }
    }

    let replay_res = db.with_connection(|conn| {
        let report = sqlite_change_capture::replay_parked_changes(conn)
            .map_err(|err| SyncEngineError::InvalidArgument(err.to_string()))?;
        if report.replayed_entries > 0 {
            let _ = ReconcileFeed::rebuild_from_clock(conn)?;
        }
        Ok(report)
    });

    match replay_res {
        Ok(report) => {
            let after_fp = read_sqlite_parked_fingerprint(db).ok().flatten();
            let after_count = after_fp.map_or(0, |fp| fp.row_count);
            // `heal_parked` / `ensure_private_base_link_tables` can replay parked link rows before
            // `replay_parked_changes` runs, leaving `report.replayed_entries == 0` even though
            // `_privatebase_parked` shrank. Measure total drained rows so we always rebuild the
            // reconcile feed and notify watchers/UI.
            let healed_count =
                usize::try_from(before_count.saturating_sub(after_count)).unwrap_or(0);
            let total_replayed = report.replayed_entries.max(healed_count);
            if total_replayed > 0 {
                if report.replayed_entries == 0 {
                    let _ = db.with_connection(|conn| {
                        let _ = ReconcileFeed::rebuild_from_clock(conn)?;
                        Ok(())
                    });
                }
                let _ = db
                    .write_notifier()
                    .notify_change(TableSet::All, ChangeOrigin::Remote);
                (total_replayed, None, had_heal_err)
            } else if had_heal_err {
                // Do not cache a no-op fingerprint when link-table healing failed transiently;
                // back off and retry instead of stalling permanently.
                (0, last_noop, true)
            } else {
                (0, after_fp, false)
            }
        }
        Err(SyncEngineError::DatabaseLocked(_)) => (0, None, false),
        Err(err) => {
            tracing::warn!(error = %err, "transient error replaying _privatebase_parked rows");
            (0, last_noop, true)
        }
    }
}

fn read_sqlite_parked_fingerprint(
    db: &SyncedDatabase,
) -> Result<Option<SqliteParkedFingerprint>, SyncEngineError> {
    db.with_connection(|conn| {
        let has_parked: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_privatebase_parked'",
            [],
            |row| row.get(0),
        )?;
        if has_parked == 0 {
            return Ok(None);
        }
        let (row_count, max_park_seq): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(MAX(park_seq), 0) FROM _privatebase_parked",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if row_count == 0 {
            return Ok(None);
        }
        let has_tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_privatebase_tables'",
            [],
            |row| row.get(0),
        )?;
        let synced_tables_count = if has_tables == 1 {
            conn.query_row(
                "SELECT COUNT(*) FROM _privatebase_tables WHERE paused = 0",
                [],
                |row| row.get(0),
            )?
        } else {
            0
        };
        Ok(Some(SqliteParkedFingerprint {
            row_count,
            max_park_seq,
            synced_tables_count,
        }))
    })
}

fn is_park_corruption_error(err: &SyncEngineError) -> bool {
    matches!(
        err,
        SyncEngineError::ParkStoreCorrupt(_)
            | SyncEngineError::Codec(_)
            | SyncEngineError::Envelope(_)
            | SyncEngineError::InvalidSessionSignature(_)
            | SyncEngineError::ForgedAuthor { .. }
            | SyncEngineError::DeviceRevoked(_)
            | SyncEngineError::DeviceUnauthorized(_)
            | SyncEngineError::StaleKeyGeneration { .. }
            | SyncEngineError::AccountMismatch { .. }
    )
}

fn propagate_needs_snapshot(
    live_store: &ParkStore,
    tracker: &Arc<ParkStatusTracker>,
    reason: ParkCapExceededReason,
    error_code: Option<u32>,
    now_ms: u64,
) {
    let _ = live_store.mark_needs_snapshot(reason);
    let kind = if error_code.is_some() {
        ParkStatusEventKind::Error
    } else {
        ParkStatusEventKind::CapExceeded
    };
    tracker.update_and_emit(kind, now_ms, |s| {
        s.state = ParkState::NeedsSnapshot;
        s.draining = false;
        s.needs_snapshot = true;
        s.cap_exceeded_reason = Some(reason);
        if let Some(code) = error_code {
            s.last_error_code = Some(code);
        }
        s.parked_count = 0;
        s.parked_bytes = 0;
        s.oldest_parked_at_unix_ms = None;
    });
}

fn handle_corrupt_slot(
    slot_store: &ParkStore,
    live_store: &ParkStore,
    tracker: &Arc<ParkStatusTracker>,
    is_deferred_slot: bool,
    deferred_dir: &Path,
    stage_lock: &Mutex<()>,
    now_ms: u64,
) {
    let _ = slot_store.clear_all();
    if is_deferred_slot {
        cleanup_slot_dir(slot_store, deferred_dir, stage_lock);
    }
    propagate_needs_snapshot(
        live_store,
        tracker,
        ParkCapExceededReason::StoreCorrupt,
        Some(error_codes::PARK_STORE_CORRUPT),
        now_ms,
    );
}

fn cleanup_slot_dir(slot_store: &ParkStore, deferred_dir: &Path, stage_lock: &Mutex<()>) {
    let _guard = stage_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = slot_store.clear_after_drain();
    let _ = fs::remove_dir(slot_store.dir());
    let _ = fs::remove_dir(deferred_dir);
}

fn dir_has_parked_batch_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(PARK_ENTRY_FILE_EXT_V2))
            && entry.metadata().is_ok_and(|m| m.is_file())
    })
}

fn list_deferred_slot_dirs(deferred_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(deferred_dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_dir() {
                return None;
            }
            let name = entry.file_name().to_str()?.to_owned();
            Some((name, path))
        })
        .collect();
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    dirs.into_iter().map(|(_, path)| path).collect()
}

fn count_parked_files_in_dir(dir: &Path) -> (u64, u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0_u64;
    let mut bytes = 0_u64;
    for entry in entries.flatten() {
        let name_ok = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(PARK_ENTRY_FILE_EXT_V2));
        if !name_ok {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(meta.len());
        }
    }
    (count, bytes)
}

fn count_deferred_batches(deferred_dir: &Path) -> (u64, u64) {
    let mut count = 0_u64;
    let mut bytes = 0_u64;
    for slot_dir in list_deferred_slot_dirs(deferred_dir) {
        let (slot_count, slot_bytes) = count_parked_files_in_dir(&slot_dir);
        count = count.saturating_add(slot_count);
        bytes = bytes.saturating_add(slot_bytes);
    }
    (count, bytes)
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
