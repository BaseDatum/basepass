# Wave 14 spec: re-pin, fixes, agent secrets

Owner ruling 2026-12-30 23:48: the old wave 14 notes and the wave 15 agent-secrets design are merged into one wave, built in THREE PHASES in this order. Commit and push to origin/main at the end of each phase, so the owner can test the fixes while phase 3 is being built. Do not start a phase until the previous one is pushed with a green gate.

## Phase 1 — Re-pin Private Base and re-measure AutoFill memory
- Move every Private Base git dependency in Cargo.toml (privatebase, agent-seat, sealed-envelope, device-keys, and any other crate from BaseDatum/privatebase) from rev ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe to ca2c17ea88770b0407b1c2e7233dbadd23a595bb. Update Cargo.lock (cargo update -p for those crates only).
- The slim-build fix: with `default-features = false, features = ["bundled"]` the privatebase crate no longer links peer-transport or the 7 other optional capability crates. Make sure the iOS AutoFill / extension FFI crates use exactly that feature set, and that only the targets that need a capability enable it.
- Verify: `cargo tree -e normal -i peer-transport` for the AutoFill crate on the host and on aarch64-apple-ios-sim (expect it to be absent). Re-measure the iOS AutoFill extension's peak memory with the same method as wave 7 (baseline 31.56 MiB; the Jetsam limit is 30 MiB). Record the number and the method.
- If the re-pin fails to build, stop phase 1, write the exact error in the report and say so in your reply (the Private Base desk fixes it). Do not edit Private Base.
- Gate, commit, push.

## Phase 2 — Fixes and Local MCP server settings
## Owner bug 22:49 — security key enrolment shows bare E3000
- Settings -> add FIDO2 security key on macOS main (fabd2dc) fails with E3000 (Private Base CRYPTO, the catch-all).
- Path: worker.rs EnrollPasskeyPrf -> UnlockController::enroll_passkey_prf -> pb.enroll_key_gate -> device_keys::add_custom_gate_slot.
  Wrong password would be E7202, so the failure is inside gate.enroll_secret (the FIDO2 PRF/hmac-secret ceremony) or slot wrap;
  map_device_keys_error's `other => DeviceKeys(other)` then convert.rs flattens it to E3000, hiding the real cause.
- App logs nothing (RUST_LOG=info, 0 bytes on stdout), so there is no trace either.
- 22:53 owner: key is a YubiKey 5 (supports hmac-secret) — so not a hardware limit. Touch ID enrolment ALSO fails ("Biometric enrollment failed: …", worker.rs:1773).
- Lead for Touch ID: the test build is ad-hoc signed (no Team ID, no entitlements, no Info.plist). Biometry-protected keychain items need the data-protection keychain + keychain-access-groups entitlement -> errSecMissingEntitlement (-34018) on an unsigned build. Wave 14 must produce a properly signed dev .app bundle (dev cert + entitlements) for owner testing, and show the OS status code in the error.
- YubiKey: cause not yet proven; need the real underlying error (see logging fix).
- 22:55 owner: security-key enrol never asks for the password. Confirmed: settings.rs:815 sends EnrollPasskeyPrf { current_password: None }. Fix: prompt to confirm the master password (same modal as biometric), pass it through, and say 'touch your key now' while waiting.
- 22:55 owner: 'Prepare Recovery Kit' does nothing after entering the password. Cause: worker returns RecoveryKitReady, but state.rs:2933 only stores the artifact if locked_mut() (lock screen). In the unlocked Recovery Center it is silently dropped. Fix: handle it in the unlocked state too, open the kit view, and add a test that presses the button while unlocked and sees the 24 words.
- 22:58 owner: Create Device Invite shows no QR (LAN QR does). sync_diagnostics.rs:468 calls QrMatrix::encode_secret(...).ok(), so any encode error is silently dropped and the well shows only 'ready (concealed)'. Most likely cause: the Private Base invite token is larger than a QR holds (~2.3 KB at Medium; post-quantum keys/signatures inflate it). The LAN offer is a small payload. Fix: log the token length and error. If it's too big, use Low ECC, or ask Private Base for a compact invite (short code or link.cipharx.com URL that fetches the encrypted invite), and show 'too large for QR — copy instead' rather than nothing.
- 23:00 refinement for the invite QR, in this order: (a) measure the token; (b) if it's base64 text, put the raw bytes in the QR (about 25% smaller); (c) Low ECC (about 27% more room than Medium); (d) only if it still won't fit in a version-40 QR (2,953 bytes at Low), use a short link.cipharx.com code. Also test that a phone can scan it off the screen at the size it's drawn: a version-40 QR at 180px is too dense, so let it grow to fill the well.
- Fix: (1) CiphArx: log + surface the underlying authenticator error (no PIN set, no hmac-secret/PRF support, touch timeout, wrong key) with a plain message in ctap_prompt.rs failure mapping; (2) ask Private Base to give DeviceKeys gate-enrolment errors their own code instead of E3000; (3) app should init tracing to stderr/file.

## Local MCP server settings (owner, 23:03)
Settings › Local MCP only shows a 'Copy Pair Command' button. The owner cannot turn the server on or off, or choose its address or port. cipharx-mcp already supports `--transport http --bind 127.0.0.1:7460 --token-env` (cli.rs, server.rs), and it refuses any address that isn't loopback. Build a real settings card:
- An on/off switch for the HTTP MCP server, run by the desktop app (start it, stop it, show whether it is running, the address it actually bound, and the last error).
- Address and port fields, defaulting to 127.0.0.1:7460. Only loopback (127.0.0.1, ::1, localhost) is allowed; any other address is rejected inline with the reason, and port 0 means 'pick any free port'. Show an inline error when the port is in use.
- A bearer token: generate one, show it masked, copy it, and rotate it. Store it in the OS keystore (CIPHARX_KEYSTORE=memory in tests).
- Keep the stdio pair command as a second option, plus a 'Copy MCP client config' button (the JSON with url and Authorization header).
- Save the settings per vault, and start the server automatically when the vault unlocks if it is switched on. Stop it when the vault locks.
- Tests: rejects an address that isn't loopback, reports a port in use, the switch turns the listener on and off, locking stops the server. Take a headless --snap of the card.

Extra for phase 2:
- Logging: the app initialises tracing to stderr and to a rotating log file in the data dir (no secrets in logs, ever).
- Touch ID: produce a properly signed dev .app bundle (dev cert + entitlements + Info.plist, keychain-access-groups) with a script in scripts/ so the owner can test biometry; show the OS status code in the error. If no signing identity is available on this machine, write the script anyway, say so in the report, and make the error message say exactly why biometry is unavailable in an unsigned build.
- Gate, snaps, commit, push.

## Phase 2 additions (owner, 23:49)

### Menu bar show/hide must work
- The CiphArx menu bar (tray / status item) "Show CiphArx" / "Hide CiphArx" does not work properly right now. Find the tray code (grep the app crate for tray, status item, menu bar, Show/Hide) and fix it on macOS, Windows and Linux:
  - Show brings the main window back (un-minimise, un-hide, focus it, bring it to the front on the current Space/desktop), even after the window was closed with the close button or hidden with Cmd-H.
  - Hide hides the window; the menu item label and state always match the real window state (it must not say "Hide" while the window is hidden).
  - Clicking the tray icon toggles the same way. Closing the window keeps the app running in the menu bar if that is the setting; Quit really quits.
  - Write down the root cause in the report. Add tests for the show/hide state machine, and test it by hand on macOS with the built app (CIPHARX_KEYSTORE=memory, temp data dir) and describe what you saw.

### Everything needed to publish (identity and packaging, no signing accounts yet)
The owner set up signing accounts later (see decision L10), so do everything except the actual signing/notarising with real credentials. Use reverse-DNS of cipharx.com consistently:
- Bundle / app ids (owner, 23:50: one id per platform): macOS app `com.cipharx.macos`; iOS app `com.cipharx.ios`, iOS AutoFill extension `com.cipharx.ios.autofill`, other iOS extensions `com.cipharx.ios.<name>`; macOS extensions `com.cipharx.macos.<name>`; App Group `group.com.cipharx` (shared by iOS app, AutoFill and macOS); keychain access group `$(AppIdentifierPrefix)com.cipharx.shared`; Android applicationId `com.cipharx.android`; Linux app id / Flatpak / desktop file `com.cipharx.linux`; Windows MSIX identity `com.cipharx.windows` with publisher placeholder; browser extension: Firefox gecko id `extension@cipharx.com`, stable Chrome key placeholder documented. CLI binary stays `cx`.
- Apple team (owner, 23:51): every CiphArx Apple bundle id, App Group and keychain access group uses team `8H548FVL95`. Put DEVELOPMENT_TEAM / team id = 8H548FVL95 in the identity file and use it in all Apple entitlements, the apple-app-site-association file (`8H548FVL95.com.cipharx.ios`, `8H548FVL95.com.cipharx.macos`) and the Xcode settings; the keychain access group resolves to `8H548FVL95.com.cipharx.shared`. Do not register ids in the Apple portal and do not read the owner's login keychain for signing identities; the packaging script takes `$CIPHARX_SIGN_IDENTITY` and the owner runs the signed build.
- Put the ids in ONE place (e.g. a `packaging/identity.toml` or workspace metadata) and have every build script, Info.plist, entitlements file, AndroidManifest/gradle, .desktop, AppStream metainfo, MSIX manifest and extension manifest use it or be checked against it by a test.
- macOS: Info.plist (name, version from Cargo, LSUIElement/menu-bar behaviour matching the setting, usage strings for biometry/camera if QR scanning, URL scheme `cipharx://`, associated domain `applinks:link.cipharx.com`), entitlements (hardened runtime, keychain-access-groups, app group, network client/server for loopback listeners), app icon set (.icns from assets/brand), a `scripts/package-macos.sh` that builds the .app bundle, signs with `$CIPHARX_SIGN_IDENTITY` if set (ad-hoc otherwise), and has notarytool/stapler steps gated on env vars.
- iOS: Xcode project/target settings or the generator config with the ids, app + AutoFill entitlements, app group, associated domains, icons, launch screen, privacy manifest (PrivacyInfo.xcprivacy) and export-compliance key (ITSAppUsesNonExemptEncryption with the right value and a note).
- Android: applicationId, versionCode/versionName from Cargo version, adaptive icons, App Links intent filter for link.cipharx.com, autofill service declaration, signing config read from env/keystore properties (not committed).
- Windows: MSIX/AppxManifest or WiX config with identity, icons, version; signing step gated on env.
- Linux: .desktop file, AppStream metainfo, icons in hicolor sizes, Flatpak manifest; .deb/.rpm config if cargo-deb/cargo-generate-rpm is already used.
- Web: `link.cipharx.com` needs `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` in the web package, filled from the identity file (team id and cert fingerprint as clearly marked placeholders).
- Write `packaging/PUBLISHING.md`: per platform, what is done, the exact env vars/credentials still needed (Apple Team ID, Developer ID cert, App Store Connect API key, Android upload keystore, Windows code-signing cert, store listings), and the command to produce a release artefact. A test checks that no file contains a leftover BasePass/bp id or an id that disagrees with the identity file.
- Never commit secrets, keystores or certificates. Do not create store listings or developer accounts.
- Gate, snaps, commit, push (phase 2 push includes these).

## Phase 3 — Agent secrets (the design below is binding)
Owner decisions: 2026-12-30 23:26 (L55), 23:28, 23:36. Status: build in this wave, phase 3.

## Goal
CiphArx is the AI-native personal secrets manager. Agents use named secrets but **never see their values**, and CiphArx does **not** own the agent loop. No MCP wrapper/aggregator is used. Redacting secrets at an AI gateway is a safety net only.

## Pattern
1. **CiphArx MCP server** (exists, `cipharx-mcp`, rmcp) is the control plane. Through it an agent lists secrets by *name*, asks for access through its **seat**, waits for the owner's approval, and learns its references and local endpoints. It never returns a value.
2. **Local outbound proxy** is the data plane. It runs inside the desktop app while the vault is unlocked and adds the real credential only when a request leaves for the host that credential is bound to.
3. **Local protocol endpoints** (fixed localhost ports) are the data plane for non-HTTP traffic: CiphArx does the real login upstream.
4. **SSH agent** (exists) covers Git and SSH.

Every place where a value is used is checked against: the seat's grant, the destination binding (host/port), any approval required, and an audit entry. Values are zeroized after use.

## 1. HTTP(S) proxy
- Listens on loopback only (default 127.0.0.1:7461; configurable like the Local MCP card). Each connection authenticates with a per-seat proxy token: `HTTPS_PROXY=http://seat:<token>@127.0.0.1:7461`.
- Decrypts and re-encrypts TLS only for hosts that have a rule; everything else is a blind `CONNECT` tunnel.
- **Rules per secret:** `host` (exact or `*.suffix`), optional path prefix, and how the secret is injected: `header` (e.g. `Authorization: Bearer {v}`, `x-api-key: {v}`), `basic`, `query param`, or `replace` (swap a `cx://` reference anywhere in the headers or body).
- A reference sent to a host the secret is **not** bound to is never replaced; the request is blocked with 403 and audited. This host binding is the real security, not scrubbing.
- **Response scrubbing:** if a value (or its base64/URL-encoded form) shows up in a response body, it is replaced with its reference. This is defense in depth only.
- **AWS SigV4 and similar signed APIs:** match on the host and the `AWS4-HMAC-SHA256` header; remove the agent's signature (made with a placeholder key id) and sign the request again with the real key (`aws-sigv4` crate). Add GCP service-account token minting as a stretch goal.
- **CA:** a CiphArx-generated local CA (keys kept in the keystore). **Never installed in the system trust store.** It is exposed only through each tool's own variables: `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, plus `NODE_USE_ENV_PROXY=1` (Node's built-in fetch ignores proxy variables otherwise). Tools with their own certificate store or pinning get a short per-tool note.

## 2. Non-HTTP protocol endpoints
A local listener per credential: the agent connects with no password, and CiphArx does the real login upstream over TLS, then just passes bytes through.

| Target | Adapter | This wave |
|---|---|---|
| Redis | Sends `AUTH` / `HELLO` itself when the connection opens | Yes |
| Postgres | Accepts the agent's login locally (trust or a per-seat token), does the real SCRAM login upstream (pgwire) | Yes |
| mTLS endpoints | Holds the client certificate and opens the TLS connection itself | Yes |
| MySQL/MariaDB, MongoDB, SMTP/IMAP | Same pattern | Later |

## 3. Making it convenient (without `cx agent launch`)
Everything above is always on while the vault is unlocked. The work is pointing tools at it.

### a. One-click "Connect" for each agent tool (Settings › Agents)
A Connect button for Claude Code, Codex, Cursor, Gemini CLI, OpenCode and VS Code. CiphArx writes that tool's own config file: the MCP server entry (URL + bearer token, or the stdio pair command), the proxy variables, the CA variables, and the seat to use. It **shows a diff before writing**, keeps a backup, and has **Disconnect/undo**. There is a status line per tool (connected / config changed outside CiphArx). Seats are created per connected tool by default.

### b. Fixed local addresses
The user names a protocol credential once (e.g. `prod-db`), and it gets a **stable localhost port** (e.g. 127.0.0.1:15432), saved per vault, that is always there while the vault is unlocked. Config files, `.env` files and database clients can point there permanently. Port collisions are shown inline; while the vault is locked the endpoint refuses connections with a clear error.

### c. References in `.env` files
A `cx://<vault>/<item>/<field>` reference (e.g. `OPENAI_API_KEY=cx://Work/OpenAI/api-key`) is safe to commit or share. The proxy replaces it in outgoing requests to the bound host only. Protocol endpoints are referenced as `postgres://127.0.0.1:15432/app` with no password. `cx env check` lists the references in a file and whether each one resolves and is granted.

### d. Shell hook
`eval "$(cx hook zsh|bash|fish)"` (PowerShell too). When you `cd` into a folder with a `.cipharx` file (seat + references + endpoints), it exports the proxy, CA and endpoint variables, like direnv, and removes them when you leave. Shells with no `.cipharx` file are not touched.

### e. `cx run -- <command>`
Runs one command with the same setup (like `op run`), for scripts and CI-style one-offs. `cx agent launch <seat> -- <agent>` stays as the all-in-one wrapper; the agent's MCP servers inherit its environment.

## 4. Seats, approvals and audit
- A grant ties together seat × secret × destination binding × mode (`always`, `ask each time`, or `ask once per session`) and an optional expiry.
- An approval prompt appears in the desktop app (and on a phone through Private Base sync). It shows the seat, the secret name, the destination host and the request method/path.
- An audit log entry for every injection, block and approval, synced through Private Base and shown under Security › Audit.

## 5. Non-goals and caveats
- A shell-capable agent given a raw value through `cx run` can leak it; prefer references through the proxy and endpoints. The docs must say so.
- No MCP aggregator/wrapper. Gateway redaction is out of scope (a safety net only).
- Remote/hosted agents (not on this machine) are out of scope for v1.

## 6. Tests (all with `CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, temporary data dir)
- The proxy injects on the bound host, refuses and audits a reference sent to another host, tunnels hosts without a rule blindly, scrubs the value from responses, and re-signs SigV4 correctly against a local test endpoint.
- The CA is never added to the system trust store.
- Redis and Postgres endpoints work against local containers or fakes; mTLS works against a local test server.
- Fixed ports survive a restart, refuse connections while locked, and report collisions.
- Connect writes the expected config for each tool into a temporary HOME, shows the diff, and Disconnect restores the original byte-for-byte.
- The shell hook exports and cleans up; `cx env check`.
- Seat approval flow: `ask once` / `ask each time` / expiry.
- Headless `--snap` of Settings › Agents, the approval prompt and the audit view.

Extra for phase 3:
- The Local outbound proxy and the protocol endpoints get settings cards built the same way as the Local MCP card from phase 2 (on/off, loopback address and port, status, last error).
- Connect buttons: in tests and snaps, HOME and every tool config path point to a temp dir. Never read or write the owner's real ~/.claude, ~/.codex, ~/.cursor, ~/.gemini, ~/.config/opencode or VS Code settings.
- Redis/Postgres/mTLS tests use in-process fakes or local test servers started by the test; no Docker, no network beyond loopback.
- The local CA is generated per vault and never added to any system trust store; there is a test that proves it.
- Gate, snaps, commit, push.

## Phase 4 — Rename CiphArx → Arxiph (owner ruling 2026-12-31 01:45, binding)
Do this AFTER phase 3 is committed and pushed, as its own commit(s). The owner owns arxiph.com.
- Product name everywhere user-visible: CiphArx → Arxiph (window titles, menus, tray, About, onboarding, Recovery Kit, emails/share pages text, docs, README, store metadata). Wordmark styling: see the owner's answer appended below; until then plain "Arxiph".
- Domains: cipharx.com → arxiph.com; link.cipharx.com → link.arxiph.com (share/request links, deep links, associated domains, passkey RP/related-origin files, CSP).
- Bundle / package ids: com.cipharx.<platform> → com.arxiph.<platform> (com.arxiph.ios, com.arxiph.macos, com.arxiph.android, Windows/Linux equivalents, app groups, keychain access groups, extension ids). Apple team stays 8H548FVL95.
- Crate, package, binary and directory names: cipharx-* → arxiph-* (cipharx-app → arxiph-app etc.), env vars CIPHARX_* → ARXIPH_*, log/config/data dir names, MCP server name, native-messaging host ids, URL scheme cipharx:// → arxiph://.
- Encryption identifiers too (owner 01:46): every domain-separation / context string, KDF `info` and salt labels, HKDF/HPKE/KEM context strings, AEAD associated-data labels, signature contexts, key and record type tags, vault/file format magic bytes and headers, keychain item service names, passkey/credential labels — `cipharx`/`CiphArx`/`CIPHARX` → `arxiph`/`Arxiph`/`ARXIPH`. Regenerate every known-answer test vector and fixture that depends on them; a test that still expects an old label is a failure, not something to skip. List every changed identifier (old → new) in W14-INTEGRATION.md for the wave 15 crypto inventory.
- No migration of old vaults or old data dirs (nothing uses this yet). Do not rename the git worktree directories.
- Logo/asset files: rename file names; artwork that spells the old name gets flagged in W14-INTEGRATION.md, not redrawn.
- Proof: `rg -i ciph` over the repo (excluding lane-reports history and git) returns nothing; gate, snaps (show the new name), commit, push.
