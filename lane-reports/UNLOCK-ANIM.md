# Unlock animation — security-key / Touch ID unlock no longer flashes the master password prompt

Owner bug: "when I unlock with security key i briefly see the master password prompt during unlock
when I should instead see a nice unlock animation."

## Root cause

- `crates/arxiph-app/src/views/lock_screen.rs` (`lock_screen::view`) always mounted the master
  password input (`lock/password`), Unlock button, Touch ID / Security key buttons and recovery link
  while `VaultSession::Locked`, regardless of `locked.unlocking`.
- `crates/arxiph-app/src/state.rs` `LockedState` only carried a bare `unlocking: bool`; it did not
  know which unlock path was in flight. `trigger_passkey_unlock` set `unlocking = true` and sent
  `WorkerCommand::UnlockPasskeyPrf`; the worker ran the CTAP2 ceremony in a task and emitted
  `WorkerEvent::Unlocked` only after `vault.on_unlocked()` + `load_snapshot` (clearing the CTAP
  prompt first). In that gap — and for Touch ID (`trigger_biometric_unlock`) and the Recovery Kit
  reset (`RecoveryResetSucceeded` closes the modal before `Unlocked`) — the lock screen painted the
  password prompt. `WorkerEvent::Error` on the lock screen also left `unlocking = true` stuck, and
  `ctap_prompt::cancel_prompt` cleared `unlocking` with no error message.

## Fix

- `state.rs`: `UnlockMethod { Password, Biometric, SecurityKey, RecoveryKey }`,
  `LockScreenMode { Password, Unlocking(UnlockMethod) }`, `UNLOCK_ANIMATION_SECS = 0.52`,
  `LockedState::{unlock_method, unlock_anim_start, unlock_anim_progress}`, `begin_unlock`,
  `start_nonpassword_unlock`, `clear_unlock_state`, `view_mode`, `unlock_anim_progress`,
  `unlock_anim_eased`, `step_unlock_animation` (stepped from `poll` with 16 ms wakes only while
  advancing, zero wakes once settled), `AppState::use_password_instead`. Trigger paths enter the
  mode before anything is sent to the worker; `trigger_reject_shake`, `WorkerEvent::Error`,
  `WorkerEvent::UnlockRejected` and `RecoveryResetSucceeded`/recovery failure clear or keep it
  correctly.
- `views/lock_screen.rs`: while `view_mode()` is `Unlocking(method)`, `lock/password`, the Unlock
  button, the Touch ID / Security key row and the recovery link are not mounted. Instead:
  heading "Unlocking... Arxiph", the P2 Diamond Ring mark in a 124 pt stage with a `ProgressCircle`
  accent ring (`lock/unlock-progress-ring`), an expanding halo, a rotating conic corona sweep and a
  mark tilt/scale ease-out reveal; a status line per method (and CTAP prompt kind), a method pill,
  and a "Use master password instead" ghost button (`lock/use-password-btn`). All transforms snap
  to the settled pose under `cx.is_reduced_motion()` (halo/corona hidden).
- `desktop/ctap_prompt.rs`: `cancel_prompt` returns to the password prompt via
  `trigger_reject_shake("Security key unlock was cancelled. Enter your master password or try
  again.")` so the failure carries a clear error. `desktop_state.rs`: `scene_desktop_ctap_prompt`
  enters `Unlocking(SecurityKey)`.
- Four new named scenes: `lock-passkey-pending`, `lock-unlock-animating`,
  `lock-unlock-animating-light`, `lock-passkey-failed`; `e2e_desktop_rune.rs` scene list updated
  60 -> 64.

## Tests

- New `crates/arxiph-app/tests/unlock_anim.rs` (5 tests; stub worker via
  `VaultWorkerHandle::with_command_channel`, so the unlock stays in progress):
  - `security_key_unlock_never_shows_master_password_prompt`
  - `biometric_unlock_never_shows_master_password_prompt`
  - `use_master_password_instead_returns_to_prompt_after_security_key_start`
  - `worker_error_during_nonpassword_unlock_returns_to_password_with_error`
  - `unlock_reveal_renders_under_reduced_motion_without_errors`
- Red proof (before the fix; password path forced in `lock_screen::view`): 4 failed, 1 passed
  ("master password prompt leaked during a non-password unlock" at first frame and under reduced
  motion). After the fix: 5 passed, 0 failed.
- Related suites with `ARXIPH_KEYSTORE=throwaway:/tmp/arxiph-unlock-anim-test.keychain-db`
  (temp keychain created with `security create-keychain`), `PRIVATEBASE_NOTIFY=off`,
  `CARGO_TARGET_DIR=<worktree>/target`, `CARGO_BUILD_JOBS=4`, `--test-threads=4`:
  `app_headless` 8 passed, `e2e_desktop_rune` 9 passed, `visual_parity_gate` 7 passed.

## Snapshots (`arxiph-app --features tooling --scene <name> --tree <json> --snap <png>`, isolated HOME/ARXIPH_DATA_DIR, throwaway keychain)

- `01-lock-password-idle.png` — `lock-dark`, unchanged idle password prompt
- `02-key-pending.png` — `lock-passkey-pending`, CTAP2 touch dialog over the unlock stage
- `03-animating-mid-dark.png` — `lock-unlock-animating --at 0.26`, mid-reveal (dark, security key)
- `04-animating-settled-dark.png` — `lock-unlock-animating --at 0.60`, settled ring (dark)
- `05-animating-mid-light.png` — `lock-unlock-animating-light --at 0.26`, mid-reveal (light, Touch ID)
- `06-passkey-failed-password.png` — `lock-passkey-failed`, password prompt back with clear error
- `07-unlocked-vault.png` — `workspace-dark`, vault view after unlock

Each PNG has its `.tree.json` and `.log` beside it; all rc=0, no scrollport / duplicate sibling key
warnings.
