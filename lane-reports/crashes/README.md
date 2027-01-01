# TestFlight crash reports — com.arxiph.ios (ASC app 6854627687)

Fetched 2027-01-01 from App Store Connect `betaFeedbackCrashSubmissions` (4 submissions,
all with tester comment; 0 `betaFeedbackScreenshotSubmissions`). The `.crash` files here are
the raw `crashLog.logText` of each submission.

All four are the same termination: `EXC_CRASH (SIGKILL)`, `Termination Reason: RUNNINGBOARD
0xdead10cc` — iOS suspended the app while it still held the vault SQLite database open (file
lock) in the App Group container. Thread 0 is only the idle main run loop in every report
(the iPad report's Thread 0 symbol names are mis-symbolicated system frames; ignore them).

No archive / dSYM for these builds is left on this machine (the TestFlight pipeline deletes
its target dir), so Rust frames carry Apple's function names without line numbers; they were
mapped to source by symbol.

| # | Submitted (UTC) | Build | Source | Device / OS | File |
|---|---|---|---|---|---|
| 1 | 2026-12-31 18:36 ("Just screenshotted on settings and it crashed") | 202612311753 | before 4c34dfe | iPhone18,4, iOS 27.3.1 | `2026-12-31T183646Z-build202612311753-…crash` |
| 2 | 2027-01-01 00:01 | 202612312252 | after 4c34dfe/cbbb3c5 | iPhone18,4, iOS 27.3.1 | `2027-01-01T000107Z-build202612312252-…crash` |
| 3 | 2027-01-01 09:47 | 202701010450 | fb6f8ad (after fix) | iPhone18,4, iOS 27.3.1 | `2027-01-01T094716Z-build202701010450-AEeK…crash` |
| 4 | 2027-01-01 09:47 (Incident 454F773C) | 202701010450 | fb6f8ad (after fix) | iPad19,2, iOS 27.2.1 | `2027-01-01T094716Z-build202701010450-AIzp…crash` |

## Stacks

1. Build 202612311753: no suspend thread exists. The vault worker is idle in
   `tokio current_thread park` under `arxiph_app::worker::run_worker_loop`; the database is
   simply left open when the app backgrounds. This build predates the suspend/close path
   (4c34dfe `suspend/resume closes the vault DB for iOS background`, cbbb3c5).
2. Build 202612312252: Thread 3 `ArxiphAppDelegate.suspendVaultForBackground` (ArxiphAppMain.swift:38)
   → `ArxiphRuneNativeBridge.suspendVault()` (RuneHostBridge.swift:297) → `arxiph_ios_rune_suspend`
   → `mobile_bridge::request_suspend` → `Receiver<bool>::recv_timeout` (waiting). Thread 1 (worker):
   `run_worker_loop` → `feature_views_worker::handle_feature_views_command` → `load_active_items`
   → `ArxiphVault::get_item` → `items::get_item` → `require_vault_meta` → `read_vault_item_key`
   → `PrivateBase::get_secret` → `query_intercept::get_secret_cell` → `is_secret_column`
   → `effective_secret_columns` → `load_secret_declarations` → `SecretDeclarationRecord::decode`.
3. Build 202701010450 (iPhone): Thread 6 the same suspend chain, waiting. Thread 1 (worker):
   `run_worker_loop` (`RefreshVault`) → `cache_current_account_password` → `write_account_password_cache`
   → `write_private_file_atomic` → `File::sync_all` → `fcntl`, i.e. just after a full `load_snapshot`.
4. Build 202701010450 (iPad, 454F773C): Thread 3 the same suspend chain, waiting. Thread 2 (worker):
   `run_worker_loop` → `load_snapshot` → `ArxiphVault::get_item` → `items::load_item_metadata`
   → `item_has_passkey` → `QuickstartDatabase::query` → `SyncedDatabase::query`
   → `query_with_secret_interception` → `effective_secret_columns` → `load_secret_declarations`
   → `table_exists` → `sqlite3_step` → `encrypted_sqlite::vfs::vfs_read`.

## Root cause (crashes 2–4)

- `WorkerCommand::Suspend` went through the same FIFO channel as every other command
  (`VaultWorkerHandle::send`, crates/arxiph-app/src/worker.rs), so it waited behind whatever the
  single worker thread was doing: `RefreshVault` → `load_snapshot` (up to 200 `get_item` calls, each
  several Private Base queries that each re-read the secret declarations) or a feature-view scan of
  every item. Nothing in those loops yielded to a suspend.
- `mobile_bridge::request_suspend` gave up after `SUSPEND_ACK_TIMEOUT = 5 s`
  (crates/arxiph-app/src/mobile_bridge.rs), shorter than the worker's own close path (3 s for
  transient clones + 3 s close grace) and far shorter than the ~30 s iOS background budget.
- `ArxiphAppDelegate.suspendVaultForBackground` (platforms/apple/ArxiphApp/ArxiphAppMain.swift:30)
  is called twice per backgrounding (`didEnterBackgroundNotification` and scene phase
  `.background`). The second call reuses the one background task, and the first call's completion
  ends it. So when the first suspend returned (timed out), iOS was free to suspend the app while the
  second suspend was still waiting and the database was still open. This matches every post-fix report:
  the suspend thread is still parked in `recv_timeout` at kill time.

## Fix (branch ios-crash-fix)

- Suspend pre-empts the worker: `VaultWorkerHandle::send(Suspend)` locks the open vault on the
  caller's thread (so an in-flight scan fails at its next `ensure_unlocked` read) and sends the
  command on a priority channel the worker loop drains first (`tokio::select! { biased; … }`).
- `load_snapshot` returns on `StoreError::Locked | SecretHandleInvalidated` instead of skipping
  the remaining items one by one.
- `SUSPEND_ACK_TIMEOUT` is 20 s (resume and bounded-sync slack keep 5 s as `RESUME_ACK_TIMEOUT`).
- Swift counts pending suspends and ends the `ArxiphCloseVault` background task only after the
  last one returns (or on expiration).
- Regression test: `suspend_preempts_queued_snapshot_reloads_and_closes_database`
  (crates/arxiph-app/tests/secure_sync_worker.rs).

## Private Base performance bug (pinned rev 9f0ea8530405d60e66b19b006320c529f028c3e8)

`crates/sync-engine/src/secrets/query_intercept.rs:45` (`query_with_secret_interception`), `:106`
(`refuse_secret_column_reads`), `:127` (`get_secret_cell`) and `:179` (`set_secret_cell`) call
`effective_secret_columns` / `is_secret_column` (`crates/sync-engine/src/secrets/declarations.rs:224`,
`:242`) on every call. Each call runs `load_local_secret_columns` plus `load_secret_declarations`
(`declarations.rs:194`: `table_exists` at `:198`, then a full scan and `SecretDeclarationRecord::decode`
of every row), uncached. Every `query` and every `get_secret` therefore pays one extra
`sqlite_master` lookup, one declarations-table scan and N decodes. A vault read of K items with
M queries each does K×M of these. On device this made `load_snapshot` long enough to hold the
worker past the iOS background deadline (crashes 2 and 4 are inside these functions).
Suggested fix: cache the effective secret column map per connection, invalidated on writes to
`privatebase_secret_decls` / local declarations (or on the write notifier).
Repro: open a vault with a few hundred items, declare any secret column (Arxiph does), and profile
`ArxiphVault::get_item` in a loop: time is dominated by `effective_secret_columns`.
