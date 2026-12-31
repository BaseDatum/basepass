# Arxiph first-open vault failure — root cause and fix

## Root cause

TestFlight build `202612311230` (branch `phone-scan`) ships the real Rune app (`crates/arxiph-app`)
for the first time. TestFlight build `202612311112` shipped the native SwiftUI host, which opened
the shared vault eagerly on launch through the FFI (`AppSessionModel.bootstrapVaultIfNeeded()` →
`VaultCoordinator.openSharedSyncedVault()` → `FfiVaultHandle.openMobileSynced`).

The two builds derive **different Private Base at-rest key slots** for the same vault file:

- Private Base derives the OS-keystore slot from `(db_path, database_name)`:
  `privatebase-{stem}-{database_name}-{blake3(db_path)[..8]}` —
  `privatebase` `crates/sync-engine/src/account_recovery/recover.rs:502-510`
  (`default_key_slot_for`), called by `quickstart.rs:460-463`.
- The old native iOS build passed `database_name: vault_name` = `"Personal"` —
  `crates/arxiph-ffi/src/vault.rs:311` (previously `database_name: resolved_name.clone()`) and
  `crates/arxiph-ffi/src/sync.rs:52` (previously `database_name: vault_name.clone()`), with
  `vault_name` default `"Personal"` (`platforms/apple/ArxiphShared/ArxiphAppGroup.swift:30`).
  Its key landed under `privatebase-Personal-Personal-<hash>`.
- The new Rune vault worker built `privatebase::Options::default()` in `handle_open_vault`
  (`crates/arxiph-app/src/worker.rs`, previously ~line 3946) and never set `database_name`, so
  Private Base's default `"main"` (`privatebase` `crates/sync-engine/src/quickstart.rs:180`)
  applied. The new build looks up `privatebase-Personal-main-<hash>`.

The lookup misses, the OS keystore generates a fresh at-rest key for the new slot, and decrypting
the existing encrypted-SQLite pages fails with `encrypted_sqlite` `PageAuthentication`
(`page/sidecar authentication failed`) → `E2003`.

The old build left a passwordless placeholder vault at
`<App Group>/Vaults/Personal.sqlite3` (it opened the DB on launch without creating a master
password, so there is no `.privatebase-lock` envelope). `vault_initial_onboarding_stage`
(`crates/arxiph-app/src/onboarding_state.rs:221-238`) therefore returns `NotStarted`, the UI
starts on onboarding Step 1 of 7, and the failed `OpenVault` becomes `WorkerEvent::Error`
rendered as the red **Action Required** callout (`crates/arxiph-app/src/views/onboarding/mod.rs:121`).

Opening the vault before a master-password key exists was not the trigger for the E2003 itself
(the trigger is the stale key slot from the old build's vault file), though it is why the old
build left the placeholder behind.

## Fix

1. **Consistent database name / key slot** — added `LOCAL_VAULT_DATABASE_NAME = "main"` in
   `crates/arxiph-store/src/vault.rs:218`; the Rune worker (`worker.rs:3992`) and the mobile FFI
   (`crates/arxiph-ffi/src/vault.rs:313`, `crates/arxiph-ffi/src/sync.rs:54`) all pin it, so the
   Rune app, AutoFill extension and future vaults derive the same key slot.
2. **Silent onboarding recovery** — `quarantine_unreadable_vault` (`worker.rs:3960`) renames the
   unreadable vault file and its sidecars/WAL (`-wal`, `-shm`, `-journal`, Private Base sidecars,
   `.arxiph-onboarding`) to `<name>.unreadable-<UTC timestamp>` (never deletes) and
   `handle_open_vault` (`worker.rs:4020-4060`) retries with a fresh vault, logging at `info`, only
   while `vault_initial_onboarding_stage(path) == OnboardingStage::NotStarted`.
3. **Post-setup behaviour** — when onboarding is complete (or RecoveryKitPending), the same
   failure still emits `WorkerEvent::Error` for the unlock screen and the vault file is untouched.

## Tests

`crates/arxiph-app/tests/first_open_fix.rs`

- `onboarding_preserves_unreadable_leftover_vault_and_opens_fresh_vault_silently`
- `post_setup_unreadable_vault_shows_error_without_moving_file`

Run: `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=<worktree>/target cargo test -p arxiph-app --test first_open_fix -- --test-threads=4`
