# CiphArx Wave 13 — Guided First-Run Onboarding & Mandatory Recovery Kit Integration Report

- **Branch:** `w13` → fast-forward push to `origin/main` (base `fabd2dc`)
- **Spec:** `lane-reports/W13-ONBOARDING.md`
- **Private Base Pin:** `ffdfe13e` (unchanged; zero edits under Private Base checkouts)
- **Keychain & Notification Isolation:** All tests, headless renders, and verification runs executed with `CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, and isolated temporary `CIPHARX_DATA_DIR` paths.

---

## 1. Per-Step Implementation Summary

### Persisted Onboarding Stage & Existing-Vault Protection
- Added [`crates/cipharx-app/src/onboarding_state.rs`](../crates/cipharx-app/src/onboarding_state.rs) defining `OnboardingStage` (`NotStarted`, `RecoveryKitPending`, `Complete`), `OnboardingStep`, and `OnboardingState` with `Drop` zeroization (`wipe_password_buffers`, `wipe_recovery_phrase_buffers` calling `zeroize_pdf_bytes()`, and `wipe_all_secrets`).
- Persisted per-vault onboarding state atomically (mode `0o600`, sibling temp file + `rename`) in `<db_path>.cipharx-onboarding`.
- Added synchronous Frame-1 probing (`vault_initial_onboarding_stage`) in [`crates/cipharx-app/src/main.rs`](../crates/cipharx-app/src/main.rs) before `App::run()` so fresh data directories render Step 1 (`Welcome`) immediately on Frame 1 with zero race against background `OpenVault`.
- **Existing onboarded vaults:** Any existing vault with a configured `.privatebase-lock` envelope and no `.cipharx-onboarding` sidecar resolves to `OnboardingStage::Complete` and opens the standard lock screen, never showing onboarding.
- **Lock-screen Recovery reset preserved:** Existing vaults keep the lock-screen Recovery Kit password-reset modal and QR approval flow intact; vaults with `OnboardingStage::RecoveryKitPending` display a resume indicator on the lock screen and re-enter Step 4 immediately upon master-password unlock.

### Guided 7-Step Flow (`crates/cipharx-app/src/views/onboarding/`)
1. **Step 1 — Welcome (`welcome.rs`):** Centered calm card on Dark Ink canvas with the Eclipse mark (`brand::mark_l`), two-tone `CiphArx` wordmark (`brand::wordmark_styled` with `Arx` in Faience accent), concise two-line zero-knowledge statement, `X-Wing + ML-DSA-65` badge, 7-step indicator (`Step 1 of 7`), and primary `Get Started` button.
2. **Step 2 — Create or Join (`welcome.rs`):** Two balanced option cards — **Create a new vault** (→ Step 3) and **Join from another device** (→ Step 2b inside the guided frame) — plus `Back`.
   - **Step 2b — Join from another device (`welcome.rs`, `worker.rs`):** Safely releases and removes the unconfigured, zero-item first-run placeholder database before invoking `PrivateBase::recover_request_with` (preventing `E7504` `RecoveryWouldReplaceLocalAccount`), renders the real `privatebase-recover://v1/...` QR code + 4-word SAS chips + `Copy Request Code` / `Refresh Code`, and on approval marks `OnboardingStage::Complete` and opens directly into Step 7 without creating a second Recovery Kit.
3. **Step 3 — Master Password (`master_password.rs`):** Master password + confirmation inputs with aligned `Show`/`Hide` eye toggle buttons (wired to `TextEdit::set_secure`), live Argon2id password strength meter (`estimate_password_strength`), unmistakable amber zero-knowledge callout (`Nobody can reset this password`), and `Create Vault & Continue` + `Back`. On vault creation, `worker.rs` persists `OnboardingStage::RecoveryKitPending` atomically before emitting `Unlocked`, holds a zeroizing onboarding session password only while onboarding is active, and wipes it on `CompleteOnboarding`, `Lock`, or `Shutdown`.
4. **Step 4 — Mandatory Recovery Kit (`recovery_kit.rs`, `state.rs`, `lib.rs`):**
   - **Unreachable workspace invariant:** `AppState::apply_worker_event(WorkerEvent::Unlocked)` refuses to transition into `VaultSession::Unlocked` whenever `onboarding_stage == OnboardingStage::RecoveryKitPending` or `!ob.recovery_kit_confirmed` (unless joining an existing account).
   - **No escape hatches:** Zero Skip button, zero Close button, zero Back button once the vault/kit exists, and `on_key_capture` in `lib.rs` blocks `Escape` and workspace shortcuts (`Cmd/Ctrl+N`, `Cmd/Ctrl+K`, `Cmd/Ctrl+G`, `Cmd/Ctrl+L`, `Cmd/Ctrl+,`) throughout `VaultSession::Onboarding`.
   - **Resumable after quit/crash:** Persisted `RecoveryKitPending` sidecar guarantees that relaunching and unlocking re-opens Step 4 and loads the pending Private Base Recovery Kit via `WorkerCommand::PrepareRecoveryKit`.
   - **Kit presentation & verification:** Non-selectable 24-word BIP-39 grid (4×6 side-by-side with 140 pt Offline QR on desktop/tablet; 3×8 with compact 88 pt Offline QR + `Save PDF` on phone so all 24 words, QR, Save PDF, 3 confirmation inputs, and `Confirm Recovery Kit` fit inside 390×844), zero plaintext clipboard copy button, `Save PDF` writing the existing `RecoveryKitArtifact::pdf_bytes` via `WorkerCommand::WritePrivateFile`, and real 3-word confirmation via `RecoveryService::confirm_kit`. Wrong words are rejected inline; correct words persist `OnboardingStage::Complete`, wipe all phrase/QR/PDF/confirmation buffers immediately, and advance to Step 5 (or Step 6 if no platform unlock is available).
5. **Step 5 — Optional Biometrics / Security Key (`optional_steps.rs`, `worker.rs`):** Platform-gated (skipped automatically when neither OS biometrics nor FIDO2 passkey PRF is available; default **OFF**). Offers optional `Enable` for OS biometrics (`UnlockController::configure_biometric`) and `Set Up` for FIDO2 CTAP2 PRF hardware keys alongside a clear `Skip for now` action.
6. **Step 6 — Optional Bitwarden Import (`optional_steps.rs`):** Reuses the existing `cipharx-import` pipeline (`FeatureViewsCommand::PreviewImport` / `CommitImport`) for Bitwarden JSON, Encrypted JSON, CSV, and ZIP exports, shows live preview and post-import result count (`Imported N items (M folders, K skipped)`), and provides `Skip & Open Vault` / `Open Your Vault`.
7. **Step 7 — Workspace Guiding Empty State (`views/detail.rs`, `views/workspace.rs`, `views/responsive.rs`):** Shared `empty_vault_guide` bordered card rendered on desktop, tablet, and phone when the unlocked vault has zero active items, displaying the Eclipse brand mark, `"Your encrypted vault is ready"`, and direct actions for **New login**, **Generate password**, and **Import** (using `Icon::DOWNLOAD`).

---

## 2. Join Path & Private Base Recovery Kit Ownership Finding

Audited the pinned Private Base SDK (`BaseDatum/privatebase` @ `ffdfe13e`) — specifically `docs/account-recovery.md`, `docs/contract-recovery.md`, `crates/privatebase/src/recovery.rs`, `crates/privatebase/src/recovery/approval.rs`, and `crates/sync-engine/src/account_recovery/{bootstrap,approve,recover,runtime_ops,status}.rs`.

- **Finding:** **A Recovery Kit belongs to the account, not to each device.**
- **SDK behaviour verified in source:**
  1. When a brand-new account is created (`PrivateBase::open` → `create_recoverable_account`), Private Base generates **one** 24-word BIP-39 Recovery Kit, registers it as a full-authority `FactorKind::RecoveryPhrase` factor in the account's signed `SharedRecoveryVault`, and seals the pending phrase in `<db_path>.privatebase-kit-pending` **only on the creating device**.
  2. Confirming via `pb.recovery().confirm_kit(&kit, &answers)` records a signed `SignedKitConfirmation` in `SharedRecoveryVault` (replicated to all devices over `ORCV`), deletes `<db_path>.privatebase-kit-pending` and its keystore sealing slot, and causes subsequent `pb.recovery().kit()` calls to return `E7508` (`RecoveryKitNotAvailable`).
  3. When a second device joins an existing account via `PrivateBase::recover_request_with` + `approve` (`RecoveryRequest::wait`), the approving device issues an `EnrolmentGrant` carrying the account's full `SharedRecoveryVault` (which already contains the account's Recovery Kit factor and `SignedKitConfirmation`). The joined device does **not** create `<db_path>.privatebase-kit-pending`, reports `status.kit_available_here == false` and `status.kit_saved == true`, and calling `pb.recovery().kit()` returns `E7508`.
- **Implementation consequence (verified by real two-device test `join_from_device_path_ends_in_workspace_without_creating_second_recovery_kit`):**
  - Joining from another device **must not** generate a second Recovery Kit. Upon approval completion (`WorkerEvent::QrRecoveryCompleted`), CiphArx persists `OnboardingStage::Complete`, reopens the joined vault, and lands directly in Step 7 (Workspace) with zero `.privatebase-kit-pending` file created on the joining device.
- **SDK note for approver/requester SAS UX:** In Private Base `ffdfe13e`, `PendingApproval::comparison_words()` computes the 4-word SAS on the **approver** side because `ApproveHello { nonce }` does not carry `approver_device_id` back to the requester prior to `EnrolmentGrant`. The requester screen therefore instructs the user to scan/approve on their existing device and verify the 4-word SAS shown on the approving device.

---

## 3. Verification Gates & Test Counts

| Gate / Suite | Command | Result |
|---|---|---|
| Workspace Compile | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Workspace Lint | `CARGO_BUILD_JOBS=4 cargo clippy -p cipharx-app -p cipharx-core -p cipharx-store -p cipharx-ffi --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Rust Workspace Tests | `CIPHARX_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **641 passed, 0 failed, 1 ignored** |
| New Onboarding Tests | `cipharx-app --lib onboarding_state` (2) + `--test onboarding_flow` (9) | **11 passed, 0 failed, 0 ignored** |
| Extension Checks | `cd extension && npm run typecheck && npm test && npm run build` | **25 passed, 0 failed** (typecheck + 4 browser bundles green) |
| Web Portals Checks | `cd web && npm run typecheck && npm test && npm run build` | **11 passed, 0 failed** (typecheck + Send/Request bundles green) |
| **Combined Total** | Rust + Extension + Web | **677 passed, 0 failed, 1 pre-existing ignored** |

*(The single ignored Rust test is the pre-existing opt-in `#[ignore]` throwaway-keychain smoke test in `cipharx-platform`, unchanged from Wave 12. Net test delta vs Wave 12: +11 Rust tests, 0 deleted/ignored/skipped.)*

### Onboarding Integration Tests (`crates/cipharx-app/tests/onboarding_flow.rs`)
1. `fresh_data_dir_always_enters_guided_flow_at_welcome_without_race`
2. `workspace_is_unreachable_before_recovery_kit_is_confirmed`
3. `quit_after_vault_creation_before_kit_confirmation_resumes_at_kit_step`
4. `wrong_confirmation_words_rejected_correct_ones_advance_and_clear_phrase_buffers`
5. `skipping_biometrics_and_import_lands_in_workspace_with_guiding_empty_state`
6. `onboarding_bitwarden_import_shows_result_count_and_populates_workspace`
7. `join_from_device_path_ends_in_workspace_without_creating_second_recovery_kit`
8. `existing_onboarded_vault_never_sees_onboarding_and_opens_normal_lock_screen`
9. `onboarding_scenes_render_cleanly_at_desktop_tablet_and_phone_widths`

---

## 4. Headless `--snap` Visual Audit (`lane-reports/w13-snaps/`)

All 24 screenshots (8 scenes × 3 viewports: Desktop `1180×740`, Tablet `820×1180`, Phone `390×844` at `--scale 2 --theme dark --settle`) rendered with **zero** `rune: scrollport`, duplicate-key, or offscreen paint-layer warnings and were visually inspected against `lane-reports/UI-REVIEW.md`, `lane-reports/UI-REVIEW-RULINGS.md`, and `assets/brand/README.md`:

- `lane-reports/w13-snaps/onboarding-01-welcome-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-02-choose-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-02b-join-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-03-master-password-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-04-recovery-kit-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-05-biometrics-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-06-import-{desktop,tablet,phone}.png`
- `lane-reports/w13-snaps/onboarding-07-workspace-empty-{desktop,tablet,phone}.png`

### Defects Caught & Fixed During Visual Inspection
1. Replaced leftover `BP-KIT-` fingerprint prefix in `demo_recovery_kit_artifact` with `CX-KIT-` (and removed redundant `"Fingerprint: "` label prefix so the full fingerprint renders without truncation on 390 px phone width).
2. Added `Show`/`Hide` eye toggle buttons wired to `TextEdit::set_secure` on both Step 3 master password inputs.
3. Switched Step 2b 4-word SAS display to individual pill badges and stacked the mobile join footer so phone never wraps with a dangling bullet or orphan word.
4. Switched Step 4 phone layout to a compact 3×8 word grid + side-by-side 88 pt Offline QR / `Save PDF` / clipboard notice + 3-column confirmation row so all 24 words, QR, PDF action, 3 confirmation inputs, and `Confirm Recovery Kit` fit inside `390×844` with zero cut-off; desktop/tablet use 4×6 words side-by-side with 140 pt Offline QR above the fold.
5. Updated `scene_onboarding_import` to show the pre-import Step 6 screen (format pills, `Choose Bitwarden Export File`, and `Skip & Open Vault`), updated `empty_vault_guide` to use a calm bordered card and `Icon::DOWNLOAD` for `Import`, and fixed phone topbar search toggle icon to show a magnifying glass instead of `×` when no search is active.

---

## 5. Open Items & Follow-Ups

- **Private Base requester-side 4-word SAS:** As noted in §2, `privatebase@ffdfe13e` computes the 4-word SAS on the approver side (`PendingApproval::comparison_words`) because `ApproveHello` does not include `approver_device_id`. If a future Private Base revision streams requester-side SAS words upon `ApproveHello` / `EnrolmentGrant` preview, `WorkerEvent::QrApprovalChallenge` can display the live words on the joining device in real time.
- **Joined-device local app-lock prompt (optional UX follow-up):** A newly joined device lands directly unlocked in Step 7 (matching the spec). Offering an optional prompt in Settings → Security to set a local master password / Touch ID lock gate on the newly joined device if none is configured yet is a sensible future enhancement.
- **Desktop/Linux/Windows live biometric hardware QA:** Automated tests verify the platform-gated Step 5 state machine, default-OFF invariant, and skip path hermetically (`CIPHARX_KEYSTORE=memory`); interactive Touch ID / Windows Hello / Linux polkit prompt dialogs remain manual hardware QA items on physical hosts.
