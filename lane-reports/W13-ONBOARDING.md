# Guided first-run flow (owner ruling 2026-12-30 21:58)

The owner approved a real guided first-run flow with a Recovery Kit that cannot be skipped.
CiphArx has no server: a vault whose master password is forgotten and that has no confirmed
Recovery Kit is lost for good. The flow must make that impossible by construction.

## What exists today (main fabd2dc)
- Lock screen has a first-run mode (create + confirm master password): `views/lock_screen.rs`, `LockedState.is_first_run`, worker `is_first_run` at `worker.rs` ~L2502.
- Recovery Kit dialog (`RecoveryOnboardingState`, `RecoveryModalMode::OnboardingConfirm`): 24 words, confirm 3 positions, QR + Save PDF. It only opens from a tab (lock_screen.rs ~L669), so it is optional today. That is the bug.
- Join from another device: QR approval request + 4-word SAS on the lock screen (`qr_approval_request_uri`, `qr_approval_sas_words`).
- Bitwarden import exists in Settings → Import/Export (`views/import_export.rs`).
- Biometric / passkey availability flags on `LockedState`.

## Flow (one guided sequence, its own module, e.g. `views/onboarding/`)
1. **Welcome**: eclipse logo, "CiphArx" wordmark with ArX in the accent colour, one sentence: local, post-quantum, no account, no server. One primary button.
2. **Choose**: "Create a new vault" or "Join from another device". Join reuses the existing QR approval + SAS words flow inside the guided frame, then ends at step 7.
3. **Master password**: create + confirm, strength meter, a plain warning that nobody can reset it. Reuse the secure `TextEdit`s.
4. **Recovery Kit, mandatory**: show the 24 words (copy disabled, or concealed-clipboard only), QR + Save PDF, then confirm 3 random word positions. There is no Skip or Close and no Escape-to-dismiss. Back only returns to step 3 before the kit is generated.
   - Persist an onboarding stage marker in the vault/settings store. If the app quits or crashes after the vault is created but before the kit is confirmed, the next launch unlocks and resumes at step 4. The workspace is unreachable until the kit is confirmed.
   - Wipe the phrase buffers on confirm and on drop (keep the existing zeroize behaviour).
5. **Unlock with biometrics (optional, skippable)**: Touch ID / Face ID / Windows Hello / Android biometric / passkey, only when available on the platform; hide it otherwise. Default: off unless the user opts in.
6. **Import from another password manager (optional, skippable)**: a generic step, not Bitwarden-specific. The user picks a file and the source is detected from it, or chosen from a list of every format the existing importer supports (Bitwarden is just one entry). The step shows the result count. Wording must never say 'Bitwarden' in its title or copy. (Owner ruling 22:02.) Today the importer only really handles Bitwarden (grep finds 29 Bitwarden references and 5 mentions of 1Password). So build the step around an importer-source registry that new formats plug into, list what exists, and add a generic CSV import with a column-mapping preview (most managers, browsers included, export CSV). If 1Password support is only partly there, say so in W13-INTEGRATION.md rather than offering it.
7. **Done**: land in the workspace with an empty-state that guides the first item (New login / Generate password / Import), instead of a blank list.

## Look
Follow the mockup and brand assets (`assets/brand/`) and `lane-reports/UI-REVIEW.md` rulings: Faience accent, Egyptian palette, resend-inspired calm layout, eclipse logo, centred card, a step indicator (dots or 1/7), Kit tokens only (zero raw hex). It has to work at desktop, tablet and phone widths.

## Tests (required)
- Fresh data dir always enters the guided flow at Welcome (no race; covers F1's original bug).
- The workspace cannot be reached before the kit is confirmed: no state transition, button or key route leads there.
- Quit after vault creation but before kit confirmation → the next launch resumes at the kit step.
- Wrong confirmation words are rejected; correct ones advance; phrase buffers are cleared.
- The import step offers every supported source format, not only Bitwarden.
- Skipping biometrics and import lands in the workspace with the empty state.
- Join-from-device path ends in the workspace without creating a second Recovery Kit for an existing account if the platform model says the kit belongs to the account (check against the Private Base SDK/docs; write down what you find).
- An existing vault (already onboarded) never sees the flow and opens the normal lock screen.

## Also fix
- The paint-layer warning on `import-export/export-btn` inside the scroller at `views/import_export.rs` ~L1146 (seen in the owner's wave 11 session at 22:02; wave 12's snaps didn't render that panel). Render the Settings → Import/Export panel headless and confirm there are zero `rune: scrollport` warnings.

## Snaps
Render every step at desktop, tablet and phone into `lane-reports/w13-snaps/` (onboarding-01-welcome-desktop.png … plus the workspace empty state).

## Owner amendment 3 (23:00) — two unlocked-state bugs that touch the Recovery Kit and security key
1. **'Prepare Recovery Kit' does nothing when unlocked.** The worker emits RecoveryKitReady, but state.rs (~line 2933) only stores the artifact when `locked_mut()` succeeds (lock screen). In the unlocked Recovery Center it is silently dropped. Fix: handle RecoveryKitReady in the unlocked state too, open the kit view, and add a test that presses the button while unlocked and sees the 24 words. Make sure your onboarding Step 4 path and this path share one handler.
2. **Security-key enrolment never asks for the master password.** settings.rs (~line 815) sends `EnrollPasskeyPrf { current_password: None }`. Fix: prompt to confirm the master password (the same modal as biometrics), pass it through, and show 'Touch your security key now' while waiting. In onboarding Step 5, reuse the session password you already hold instead of None. Add a test that the command carries Some(password).
Same rules as before: throwaway keychain (CIPHARX_KEYSTORE=memory), PRIVATEBASE_NOTIFY=off, no edits under Private Base checkouts, and never delete ~/Library/Caches/mbx/targets/ or another worktree's target/.
