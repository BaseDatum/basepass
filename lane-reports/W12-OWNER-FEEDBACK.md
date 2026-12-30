# Wave 12 — owner feedback from hands-on testing (2026-12-30)

## F1 First launch shows Unlock instead of set-master-password  [P0]
On a fresh launch the vault is created automatically, but the lock screen asked to *unlock* a vault that had no password. After wiping the data dir it correctly showed setup. Check the `is_first_run` logic (`worker.rs` ~2475: `!existed_before_open || (!has_master_password && !has_biometric)`). Recovery-kit and account files are created at open, so `has_master_password` may be read wrong or the event may race the lock screen. Must: first launch always shows "choose + confirm master password". Add a test.

## F2 Attachments: file picker broken  [P0]
"File picker error: file dialogs need Rune's native-file-dialog feature". The workspace `rune` dependency (Cargo.toml:59, rev 9f5126a) does not enable `native-file-dialog`. Turn it on for the desktop app (it pulls in desktop-shell + dbus on Linux, so gate it to desktop targets, not iOS/Android). Check Add File on macOS, plus Windows and Linux builds.

## F3 SSH key detail: Hide/Copy buttons overlap the private key text  [P1]
In the multi-line private key field, the Hide and Copy buttons are drawn on top of the key text. The text must leave room for the button column (or the buttons should sit in a header row). Check every multi-line secret field (notes, private keys, recovery codes).

## F4 SSH private key gets password-style digit colouring  [P2]
Digits and symbols in the PEM block are coloured teal/pink the way passwords are. That doesn't fit base64 key material. Use plain mono text for keys and certificates, and keep the colouring for passwords only.

## F5 Generated SSH key defaults to "Untitled SSH Key" / "US" monogram  [P2]
Default the name to something meaningful (e.g. "SSH key · ed25519 · <date>" or the key's comment) and focus the name for editing on create.

## F6 Dev perf warning: Settings scroll repaints fully  [P3]
`recovery-center/qr-confirm-btn` needs an offscreen paint layer, which blocks scroll-only frames in Settings (settings.rs:243). Simplify its styling. Same warning for `settings/security-card` (settings.rs:243) and `watchtower/hibp-scan-btn` (watchtower.rs:172). Look for any other paint layers that aren't folded inside scrollers.

## F7 Screen-capture protection in dev builds  [P3, optional]
The setting exists (Settings → Security). Option: default it to off in debug builds so the owner can screenshot bugs.

## F8 Cancel after creating a new item leaves it saved  [P1]
Creating an item (or generating one, e.g. an SSH key) stores it right away, so pressing Cancel in the new-item editor closes the editor but leaves the item in the vault. The owner then has to delete it by hand. Cancel on a new item that has never been saved must throw the item away: either keep it as an in-memory draft until Save (preferred, so nothing is written or synced before then), or delete it and its revision on Cancel, with no Trash entry and no audit or sync event saying it was created. Cancel on an existing item still just drops the edits. Add a test: create, cancel, and the vault item count is unchanged.
