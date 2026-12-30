# BasePass wave 2 — board tasks (copied from the BasePass project board, 2026-12-30)

The contract (docs/contracts/wave-2.md) wins over these briefs where they differ.

## BP-15 — T8 Build basepass-store CRDT schema, VaultedDatabase & blobs

Implement crates/basepass-store over PrivateBase (blocked on vault-facade and facade-blobs-kdf merged to privatebase main per privatebase/docs/contracts/). Register all 9-rule-compliant synced SQLite tables (vault_meta, folders, vault_items, item_custom_fields, item_uris, item_passkeys, item_attachments, tags, item_tags, send_payloads, sends, data_requests, data_request_submissions, activity_events) with UUIDv7 TEXT PKs, explicit MergeRules (Counter/Max/Ranked), Secret Columns, Column History depths, BlobStorageMode::Sealed (Eager desktop / OnDemand mobile), watch() reactive streams, in-memory unlocked search index, and 30-day trash auto-purge.

Waits on outside work: PB-1 vault-facade, PB-6 facade-blobs-kdf (Private Base packages must be on privatebase main and deployed).

**Done when:**

1. All synced tables pass Private Base validate_table_for_sync with zero violations.
2. Locking evicts keys from RAM, invalidates SecretHandles (E7201), and preserves ReceiveAndPark spooling.
3. Two-device sync test merges concurrent edits and preserves losing password history in privatebase_col_history.

## BP-16 — T9 Wire multi-method unlock, Recovery Kit & desktop OS adapters

Build crates/basepass-platform (blocked on vault-facade, native-os-adapters, and facade-blobs-kdf merged to privatebase main) wiring Master Password (64 MiB desktop / 19 MiB mobile Argon2id), Private Base Recovery Kit (24-word BIP-39, 3-word confirm, PDF/QR, offline reset_lock_with_kit, 72 h delayed device removal), desktop BiometricProvider/PasskeyAuthenticator/PlatformKeyStore via PB-5 (macOS Touch ID via objc2-local-authentication/objc2-security 0.3.2, Windows Hello KeyCredentialManager via windows 0.101.0, Linux Master Password + FIDO2 hmac-secret via webauthn-authenticator-rs 0.6.3 and oo7 0.6.0/headless fallback; no Linux fingerprint in v1), M22 PasskeyPrfKeyGate double-ceremony + 90-day self-test, and process dump hardening (RLIMIT_CORE=0, PR_SET_DUMPABLE=0, PT_DENY_ATTACH, SetErrorMode).

Waits on outside work: PB-1 vault-facade, PB-5 native-os-adapters, PB-6 facade-blobs-kdf (Private Base packages must be on privatebase main and deployed).

**Done when:**

1. Vault unlocks and locks cleanly via password, recovery kit, and mocked/live platform gates on Linux, macOS, and Windows.
2. M22 tests reject non-reproducible PRF (E2006) and removing the last non-passkey factor (E2007).
3. Headless Linux without Secret Service degrades cleanly without crashing.

## BP-17 — T10 Implement BasePass Sends over share_link

Implement Send creation, listing, expiry cleanup, and revocation in crates/basepass-store (blocked on link-open-counter merged to privatebase main): copy explicitly selected text/credential fields and optional BlobRef files into ephemeral send_payloads (non-secret-column table so share_link includes it in rows.json, hard-deleted on expiry/revocation), create LinkMode::View links with #1 fragment keys, optional Argon2id/BIP-39 passwords, and offline VD atomic max_opens via PB-3 (falling back to LinkReach::Devices guard on raw S3 stores).

Waits on outside work: PB-3 link-open-counter (Private Base packages must be on privatebase main and deployed).

**Done when:**

1. Text, credential, and file attachment Sends decrypt cleanly through link-core tests.
2. VD-backed max_opens=1 enforces burn-after-first-open (E7806) while sender is offline.
3. Revoking a Send deletes both the send_payloads row and remote store object.

## BP-18 — T11 Implement BasePass Requests over LinkMode::Collect

Implement sensitive-data Requests in crates/basepass-store (blocked on Private Base packages request-links + branded-link-viewer reaching privatebase main and deployed; merged to privatebase main): create data_requests with custom prompt field schemas, keep ephemeral X-Wing sk_req strictly inside requester's encrypted vault, poll/fetch sealed submissions from VD/relay, unwrap payloads and chunked attachments into data_request_submissions.payload_secret, convert approved submissions into typed vault_items, and auto-revoke fulfilled links when configured.

Waits on outside work: PB-2 request-links (Private Base packages must be on privatebase main and deployed).

**Done when:**

1. Simulated responder seals credentials + file to pk_req from CollectManifestV1.
2. Adversarial test proves possession of the full request URL (#fragment included) cannot decrypt submissions without sk_req.
3. Requester unwraps submission and imports it into vault_items cleanly.

## BP-19 — T12 Implement Watchtower & padded HIBP breach engine

Build Watchtower health analysis in crates/basepass-core and crates/basepass-store: offline checks for weak passwords (zxcvbn 3.1.2 with user_inputs), reused passwords (salted local BLAKE3 digest), aged credentials, insecure http:// login URIs, expiring payment cards, and 2FA-capable domains (bundled static directory JSON), plus opt-in HIBP Range API checks using reqwest 0.13.5 (rustls) and isolated sha1 0.11.0 with 5-char prefixes, Add-Padding: true header, and :0 dummy filtering.

**Done when:**

1. Offline audit detects all 6 hygiene issues with zero network calls.
2. Mocked HIBP tests verify only 5-char SHA-1 prefixes are sent, Add-Padding: true is set, and :0 padded hashes are ignored.
3. sha1 dependency usage is confined strictly to the hibp module.

## BP-20 — T13 Implement full importers & exporters (Bitwarden, KDBX, 1PUX, CXF)

Implement complete vault portability in crates/basepass-core and crates/basepass-store: KeePass .kdb/.kdbx v3/v4 import & export via keepass 0.18.9 (including history and attachments), 1Password .1pux & Proton Pass ZIP via zip 9.10.1 + serde_json, Bitwarden JSON/encrypted JSON, Dashlane JSON/CSV, Chrome/Safari/Firefox/Edge CSV via csv 1.4.0, Private Base .privatebase-backup, and FIDO CXF JSON (including stored passkeys).

Bitwarden import is a v1 requirement (owner, 2026-12-29), and it must be complete, not best-effort. Support every Bitwarden export format:
- unencrypted .json, both personal and organization exports;
- password-protected encrypted .json: read the KDF from the file (PBKDF2-SHA256 or Argon2id, with its iterations, memory and parallelism), derive the key, and decrypt the EncString fields;
- account-restricted encrypted .json: it can't be decrypted without the Bitwarden account key, so detect it and tell the user to re-export as password-protected or unencrypted;
- .csv (personal and org layouts);
- the .zip export that carries attachments.
Map every item type: login, card, identity, secure note and SSH key. Keep everything on each item: TOTP, URIs with their match type, custom fields (text, hidden, boolean, linked), password history, notes, favorite, reprompt, and stored passkeys (fido2Credentials) as BasePass passkeys. Folders become tags or folders, and organization collections become shared vaults. Show a preview with counts and skipped items before anything is written. Never write decrypted export data to disk.

**Done when:**

1. Fixture tests import all 7 competitor formats preserving TOTP, URIs, custom fields, and attachments.
2. KDBX and FIDO CXF exports round-trip cleanly back into BasePass without field loss.
3. Malformed/truncated archives fail gracefully with actionable errors.
4. Bitwarden fixtures for unencrypted JSON, password-protected JSON (PBKDF2 and Argon2id), CSV and the attachments ZIP import with every item type, TOTP, custom fields, password history, passkeys and collections intact; an account-restricted export shows a clear re-export message.

## BP-26 — T19 Build Rune app shell, lock screen & 3-pane vault workspace

Implement crates/basepass-app using lean rune features (plus woff2) and rune-kit-core (default-features = false; shell-layout, menu, table, extra-widgets, swipe-row, number-pad, markdown). Model VaultSession::{Locked, Unlocked(ZeroizingVaultState)}, build the Faience eclipse lock screen (TextInput::secure, biometric/passkey triggers, rejected-shake, Recovery Kit onboarding), 3-pane SplitView (Sidebar, El::virtual_rows 10k+ list, detail/editor with Resend-style Secret Wells, character-class password syntax, TextArea secure notes with return_inserts_newline(true)), and live watch() bindings.

**Done when:**

1. Headless rune-headless --snap tests pass with App::strict_keys(true) in light, dark, and increased-contrast modes.
2. Locking drops and zeroizes Unlocked state and blanks all secret views immediately.
3. Virtualized 10,000-item list scrolls cleanly with 0% idle CPU at rest.

## BP-31 — T24 Build Rune-free basepass-ffi UniFFI (0.31.0) facade

Create crates/basepass-ffi (blocked on mobile-cross-ci merged to privatebase main; staticlib/cdylib, uniffi =0.31.0, zero rune deps, release-small with panic = "unwind") exposing lock/unlock (19 MiB mobile Argon2id), URI/eTLD+1 credential lookup, TOTP code generation, passkey-authenticator make_credential/get_assertion, and BiometricProvider/PasskeyAuthenticator/PlatformKeyStore callback traits with Swift and Kotlin binding generation.

Waits on outside work: PB-7 mobile-cross-ci (Private Base packages must be on privatebase main and deployed).

**Done when:**

1. uniffi-bindgen generates compiling Swift and Kotlin bindings cleanly.
2. Cross-compilation succeeds for aarch64-apple-ios, aarch64-apple-ios-sim, aarch64-linux-android, and x86_64-linux-android.
3. Extension-path RSS benchmark stays below 25 MiB.

## BP-37 — T30 Build basepass-native-host WebExtension bridge

Implement pure-Rust crates/basepass-native-host (zero GUI deps) speaking standard Chrome/Firefox/Edge 4-byte native-endian length-prefixed JSON over stdin/stdout, bridging browser extension requests to basepass-app via basepass-ipc with X25519 pairing-code verification, and adding bp browser install manifest registration.

**Done when:**

1. Framing unit/fuzz tests handle messages up to 1 MiB and clean EOF shutdown.
2. Pairing handshake authenticates the extension to basepass-app and rejects unpaired processes.
3. Native host binary integrates cleanly into desktop installers.

## BP-48 — T41 Agent seats: give agents scoped password access

Build basepass-agent on Private Base's agent-seat crate (orchidb crates/agent-seat): the user grants an AI agent a scoped, expiring, revocable seat over named vaults/items; agent writes land as proposals the user merges or rejects; every agent read/write is in the audit trail. GUI + CLI grant screens say plainly when the agent's model runs in the cloud. Do not reimplement seat crypto.

**Done when:**

1. A user grants, lists and revokes a seat from the app and the CLI.
2. An agent with a seat reads only items in scope; out-of-scope reads fail with the agent-seat error.
3. Seat activity shows in the vault's audit view.

