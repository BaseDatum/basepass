<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Threat Model & Parser Hardening Register

- **Status:** Canonical Arxiph Threat Model (`BP-40 / T33`, updated through Post-Quantum Hardening)
- **Workspace Baseline:** `BaseDatum/arxiph` (full crypto inventory in `docs/crypto-inventory.md`, external audit brief in `docs/audit-brief.md`)
- **Upstream Platform Pin:** `BaseDatum/privatebase` @ `9f0ea853` (uniform across all workspace crates; `mcp` feature off by default)
- **GUI Engine Pin:** `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a` (isolated strictly to `arxiph-app` and `arxiph-theme`)
- **Archival Baseline:** Consolidates and supersedes the Wave 5 static audit snapshot (`docs/security/threat-model.md`, preserved read-only for audit history) with post-Wave-5 remediation verification, Wave 6 dependency remediation (`W6-DEPS`), Apple 30 MiB RSS & Windows 11 CTAP2 plugin boundaries, and the 4-target `cargo-fuzz` parser hardening register (`fuzz/`).

---

## 1. System Architecture & Zero-Server Boundary

Arxiph is a **100% client-side**, local-first password, passkey, TOTP, SSH key, and sensitive-data manager built exclusively on **Private Base** client SDK crates (`privatebase`, `encrypted-sqlite`, `sealed-envelope`, `device-keys`, `agent-seat`, `link-core`, `evidence-verify`, `privatebase-native`, `privatebase-crdt-merge`, `sqlite-change-capture`, `privatebase-wasm`). Arxiph ships **zero** backend server crate, custom relay, hosted API, control-plane admin caller, or embedded secret key.

### 1.1 Client Identifiers & Local-Only Daemons

Verified across `crates/arxiph-core/src/project.rs`, `crates/arxiph-store/src/vault.rs`, `crates/arxiph-ffi/src/config.rs`, and `crates/arxiph-wasm/src/lib.rs`:

- **Public Project ID:** `16b298ce987a15b1100107555f7a8ca2` (`DEFAULT_PRIVATEBASE_APP_ID`).
- **Only Embedded Private Base Key (Public, Client-Safe):** `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` (`DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`). Zero `pb_sec_*` or control-plane secret keys exist anywhere in the repository.
- **Environment Variable Prefix:** Exclusively `ARXIPH_PRIVATEBASE_*` (`ARXIPH_PRIVATEBASE_APP_ID`, `ARXIPH_PRIVATEBASE_PUBLISHABLE_KEY`, `ARXIPH_PRIVATEBASE_REGION`, `ARXIPH_PRIVATEBASE_ENVIRONMENT`, `ARXIPH_PRIVATEBASE_AUTH_ISSUER`, `ARXIPH_PRIVATEBASE_JWKS_URL`, `ARXIPH_PRIVATEBASE_VIEWER_KEY_ID`, `ARXIPH_PRIVATEBASE_VIEWER_HOST`).
- **Private Base Relay Boundary:** The Private Base relay / Virtual Device sees only end-to-end encrypted CRDT deltas, sealed blobs, and sealed Send/Request ciphertexts. It never receives `VaultKey`, `VaultItemKey`, `ItemKey`, master passwords, passkey private keys, or `#1` link URL fragments.
- **Local-Only Daemons (Never Exposed on Non-Loopback Networks):**
  - `arxiph-app` local IPC server: Unix domain socket (`0600` in `0700` dir) or Windows named pipe (`D:P(A;;GA;;;<USER_SID>)`).
  - `arxiph-ssh`: local OpenSSH agent Unix socket / Windows `openssh-ssh-agent` named pipe.
  - `arxiph-mcp`: strictly local `stdio` or loopback-only (`127.0.0.1` / `::1`) Streamable HTTP (`allow_non_loopback` is unconditionally refused at `crates/arxiph-mcp/src/server.rs:138-143`).

### 1.2 Architecture & Trust Boundary Diagram

```text
+---------------------------------------------------------------------------------------+
| LOCAL USER DEVICE (Trusted Execution Boundary)                                        |
|                                                                                       |
|  [arxiph-app (Rune GUI)] <--- X-Wing + XChaCha20-Poly1305 IPC ---> [bp / arxiph]  |
|    |-- arxiph-store (PrivateBase VaultedDatabase, CRDT, Secret Columns, Travel)     |
|    |-- arxiph-crypto (XChaCha20-Poly1305, BLAKE3, X-Wing, ML-DSA-65+Ed25519)        |
|    |-- arxiph-import (12 in-memory untrusted parsers, zip_guard, zeroizing RAM)     |
|    |-- arxiph-watchtower (offline audit + opt-in HIBP PQ TLS X25519MLKEM768)        |
|    |-- arxiph-ssh (OpenSSH Agent, per-use owner modal, RFC 8332 no-SHA-1)           |
|    +-- IpcApprovalBridge (60s fail-closed modal, lock-cancelling)                     |
|          ^                         ^                         ^                        |
|          |                         |                         |                        |
|   [arxiph-mcp]         [arxiph-native-host]      [arxiph-win-plugin]            |
|   (stdio / loopback HTTP)  (4B-NE JSON stdio)         (Win11 COM / CTAP2 CBOR)        |
|   |-- agent-seat RO copy           ^                         ^                        |
|   +-- per-(item,field) queue       |                         |                        |
|                                    v                         v                        |
|  [Mobile Native Shells]     [MV3 Browser Extension]   [Windows webauthn.dll]          |
|    |-- arxiph-ffi (UniFFI   |-- Background SW (no storage)                          |
|    |   0.31, zero rune/rmcp,  |-- Popup (concealed IPC copy)                          |
|    |   8 MiB PQ worker stack, +-- Content (Closed Shadow DOM, zero secrets,           |
|    |   < 30 MiB AutoFill RSS)     live userActivation, cross-origin iframe refusal)   |
|    |-- Apple Keychain Group (Owner / Reader) + Secure Enclave                         |
|    +-- Android KeyStore + BiometricPrompt + FLAG_SECURE + allowBackup=false           |
+-------------------------------------------+-------------------------------------------+
                                            |
                    End-to-End Encrypted Ciphertext Only (Zero Server)
                                            v
+---------------------------------------------------------------------------------------+
| UNTRUSTED / HONEST-BUT-CURIOUS NETWORK & INFRASTRUCTURE                               |
|  - Private Base Relay / Virtual Device (sees only E2EE CRDT deltas, sealed blobs,     |
|    and Send/Request ciphertexts; cannot read VaultKey, ItemKeys, or #1 fragments)     |
|  - Private Base Branded Link Viewer host (serves stock viewer JS + signed theme;      |
|    see Trust Boundary 3 for T1-T10 honest web-delivered JS limits)                    |
|  - Have I Been Pwned v3 Range API (opt-in only; 5-char SHA-1 prefix + Add-Padding     |
|    over rustls X25519MLKEM768 PQ TLS; 2 MiB response cap; suffix never leaves device) |
+---------------------------------------------------------------------------------------+
```

### 1.3 Adversary Model

| Adversary | Capabilities | Primary Arxiph Defenses |
| :--- | :--- | :--- |
| **A1. Passive / Active Network Attacker ("Harvest Now, Decrypt Later")** | Captures all sync, backup, Send/Request, and Watchtower traffic today for future CRQC decryption. | X-Wing (`X25519 + ML-KEM-768`) KEM everywhere Arxiph controls the protocol; RFC 10073 `ML-DSA-65 + Ed25519` composite signatures; 256-bit Grover-safe AEAD (`XChaCha20-Poly1305` / `AES-256-GCM-SIV`); PQ `X25519MLKEM768` TLS for opt-in HIBP. |
| **A2. Compromised Sync Infrastructure / Malicious Relay / Cloud Storage** | Reads, replays, transplants, or tampers with synced rows, sealed blobs, or backup files. | Per-item random 256-bit `ItemKey` with domain-separated fixed-width AAD (`vault_id`, `item_id`, `key_ver`, `item_type`, `rev`, `attachment_id`); `SecretColumn` isolation; post-eviction `VaultItemKey` rotation; offline `.pbevidence` verification. |
| **A3. Other Local OS User (Multi-User Machine)** | Attempts to connect to local IPC sockets/pipes, plant symlinks, or read pairing credentials / vault files. | Unix `0700` dirs / `0600` files & sockets, `O_NOFOLLOW` + open-FD UID/mode verification, `SO_PEERCRED` / `LOCAL_PEERCRED` + `LOCAL_PEERPID`; Windows `D:P(A;;GA;;;<USER_SID>)` pipe DACL, `%SystemRoot%\System32\icacls.exe` SID-pinned ACLs, `OpenProcessToken`/`EqualSid`; process dumpability hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `PT_DENY_ATTACH`) across all binaries. |
| **A4. Malicious / Compromised Web Page or Cross-Origin Iframe** | Runs arbitrary JS in the browser tab; injects hidden honeypots, synthetic click events, or cross-origin iframes; attempts passkey or password harvesting. | Zero secrets in content scripts; Closed Shadow DOM (`mode: "closed"`); `ev.isTrusted` gating; live `navigator.userActivation?.isActive` passkey relay; strict `rpId` vs `origin` PSL validation; honeypot/hidden-field rejection; cross-origin iframe `APPLY_FILL_FROM_POPUP` refusal. |
| **A5. Malicious / Prompt-Injected Local AI Agent** | Holds a valid MCP seat token; attempts to exfiltrate out-of-scope items, race concurrent disclosures, bulk-dump secrets, bypass owner approval, or hide remote model usage. | Private Base `agent-seat` read-only SQLite scope copy (zero secret columns); single-field disclosure; fail-closed `DenyAllApprover` / `IpcOwnerApprover` with mandatory cloud-model warning; per-`(ItemId, field)` FIFO queue + `secret_disclosure_lock`; signed read receipts. |
| **A6. Border / Physical Device Inspection (Offline/Locked Device)** | Seizes locked/unlocked device, inspects disk/WAL/backups, or coerces unlock of travel-safe vaults. | `WholeDatabase` key-evicting lock (`E7201`) with `ReceiveAndPark` spooling; Travel Mode zero-tombstone local purge of non-safe vaults + sidecars (`-wal`, `-shm`, `.blobs`, `.privatebase-*`); Android `FLAG_SECURE` + `allowBackup=false`; Apple background privacy shield & auto-lock. |
| **A7. Malicious Untrusted Input Provider (Import File, Peer Frame, CBOR, Link)** | Supplies crafted ZIP bombs, pathological KDF headers, deep CBOR/JSON nesting, malformed UTF-8, oversized length prefixes, or forged link bundles to crash, OOM, or bypass validation. | Streaming bounded readers (`zip_guard`, `FrameDecoder`, `read_native_frame`, `MAX_CTAP_CBOR_BYTES`, `LINK_MAX_URL_CHARS`), recursion bounds (`serde_json` 128, `ciborium` 256), strict zero-`unsafe` parsers, and 4 `cargo-fuzz` targets (`fuzz/`). |

---

## 2. Trust Boundary 1 — Local Vault & Key Hierarchy (`arxiph-crypto`, `arxiph-store`)

- **Symmetric Cipher & Domain-Separated BLAKE3 KDF (`crates/arxiph-crypto/src/item.rs`):**
  - `XChaCha20-Poly1305` (256-bit key, random 192-bit CSPRNG nonce via `getrandom`, 128-bit Poly1305 tag — 128-bit post-quantum security under Grover's algorithm).
  - `VaultItemKey = BLAKE3::derive_key("Arxiph 2026 vault item key v1", vault_key || vault_id)` (`item.rs:72,430-436`).
  - `ItemPayloadKey = BLAKE3::derive_key("Arxiph 2026 item payload key v1", item_key)` (`item.rs:75,638`).
  - `AttachmentKey = BLAKE3::derive_key("Arxiph 2026 attachment key v1", item_key || attachment_id)` (`item.rs:79,670-676`).
  - `AttachmentPayloadKey = BLAKE3::derive_key("Arxiph 2026 attachment payload key v1", attachment_key)` (`item.rs:83,688`).
  - Recipient HPKE X-Wing wrap AAD domain prefix: `b"Arxiph 2026 recipient wrap v1"` (`recipient.rs:40`).
- **Fixed-Width Big-Endian AAD Layouts (Cross-Vault / Cross-Item / Rollback Transplant Prevention):**
  - **Item Key Wrap (37 B, `item.rs:441-452`):** `0x01 || vault_id (16 B) || item_id (16 B) || key_ver (u32 BE, 4 B)`.
  - **Item Payload (42 B, `item.rs:457-470`):** `0x02 || vault_id (16 B) || item_id (16 B) || item_type (u8, 1 B) || rev (u64 BE, 8 B)`.
  - **Attachment Payload (49 B, `item.rs:475-486`):** `0x03 || vault_id (16 B) || item_id (16 B) || attachment_id (16 B)`.
- **Argon2id Profiles (`crates/arxiph-store/src/vault.rs:199-205`, `crates/arxiph-ffi/src/vault.rs:209-221`):**
  - Desktop: `64 MiB` (`Standard`).
  - Mobile (`arxiph-ffi`): `19 MiB, t=4, p=1` (`KdfTargetProfile::MobileLowMemory`) so iOS/Android AutoFill extensions remain under the 30 MiB RSS Jetsam ceiling.
- **Key-Evicting Lock & `ReceiveAndPark` (`crates/arxiph-store/src/vault.rs:241-244,417-426`):**
  - Every vault opens with `LockScope::WholeDatabase` and `LockedSyncMode::receive_and_park_default()`.
  - `lock()` evicts SQLite and sync keys from RAM inside Private Base, invalidates live `SecretHandle`s (`E7201`), parks incoming sync deltas encrypted on disk (`ReceiveAndPark`, also quarantining stale evicted members), and wipes `InMemorySearchIndex`.
  - All secret containers (`VaultKey`, `VaultItemKey`, `ItemKey`, `SecretString`, `SecretBytes`, `SecretBox`) implement `ZeroizeOnDrop`, constant-time equality (`subtle::ConstantTimeEq`), and redacted `Debug`/`Display`.
- **Shared Vaults, Emergency Access, `.pbevidence` & Travel Mode (`crates/arxiph-store/src/{shared,emergency,travel}/`):**
  - Post-eviction `VaultItemKey` rotation (`shared/rotation/`) generates a fresh random `ItemKey` per item and fresh independent random key per attachment, re-encrypts every item body and attachment blob, seals level-matched `PqVaultKeyEnvelope`s (`ML-KEM-1024` `0x02` + `ML-DSA-87` `0x12` on CNSA 2.0, `X-Wing` `0x01` + `ML-DSA-65/Ed25519` `0x01` on Standard, domain `KEY_ROTATION_RECEIPT_DOMAIN` v2), and commits all items, attachments, `vault_meta`, and `vault_key_handoffs` inside one atomic SQLite transaction. Updating an item via `put_item` also generates a fresh `ItemKey` and persists the new `wrapped_item_key` atomically.
  - Offline `.pbevidence` compliance receipts are verified via `evidence_verify::verify_pack_jsonl` (`shared/evidence.rs`).
  - Emergency Access guardian envelopes (`emergency/crypto/`) dispatch on vault `SecurityLevel` (`ML-KEM-1024` `0x02` + `ML-DSA-87` `0x12` on CNSA 2.0; `X-Wing` `0x01` + `ML-DSA-65/Ed25519` `0x01` on Standard; domain `EMERGENCY_SIG_CONTEXT` v2) and verify the pinned grantor signature and minimum security level *before* HPKE decapsulation, binding `security_level`, `grant_id`, `vault_id`, `guardian_id`, `access_level`, `wait_period_secs`, and `issued_at_ms` in AAD.
  - Travel Mode (`travel/purge.rs`) performs zero-tombstone local filesystem deletion of non-travel-safe vault DBs and sidecars (`-wal`, `-shm`, `-journal`, `.blobs`, `.privatebase-*`) without SQL `DELETE`. Hardened in Wave 5 (`SEC-08`): `load_state_file` (`purge.rs:268-300`) enforces a 1 MiB file cap (`MAX_TRAVEL_STATE_FILE_BYTES`), Unix `(mode & 0o077) == 0`, and `fs::symlink_metadata` (never traversing symlinks during purge counting at `purge.rs:720-770`).

---

## 3. Trust Boundary 2 — Hardware & Passkey Unlock (`arxiph-platform`, `arxiph-store`, `arxiph-ffi`)

- **M22 Passkey PRF Unlock Gate (`crates/arxiph-platform/src/unlock/controller.rs:87-220`):**
  - **Sole-Factor Refusal (`E2007`):** Enforced on both enrollment (`enroll_passkey_prf`, refusing if no non-passkey gate exists) and removal (`remove_key_gate`, refusing removal of the last non-passkey gate while any `PasskeyPrf` gate remains).
  - **User Verification (`uv=true`):** Enforced on unlock ceremonies.
  - **Double-Ceremony Reproducibility & All-Zero PRF Rejection (`E2006` / `E7204`):** Enrollment and 90-day periodic self-tests (`run_passkey_self_test`) run two independent PRF evaluations over a fresh 32-byte CSPRNG `salt_nonce` and verify constant-time non-zero equality. *Upstream Private Base alignment note (`f51b6f8f`):* `parse_and_strip_credential_json` currently strips all-zero PRF outputs before `PasskeyPrfKeyGate::enroll_secret`, returning `E7204` (`BiometricUnavailable`) rather than `E2006` (`PasskeyPrfMismatch`) — fail-closed either way; tracked as Upstream Ask #3.
- **OS Hardware Keystores & FIDO2 CTAP2:**
  - **macOS / iOS:** Apple Secure Enclave / Data Protection Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.biometryCurrentSet`).
  - **Android:** `AndroidKeyStore` 256-bit `AES/GCM/NoPadding` with `setInvalidatedByBiometricEnrollment(true)` + `BiometricPrompt.CryptoObject`.
  - **Windows 11:** Windows Hello / CNG TPM KSP / DPAPI.
  - **Linux:** `org.freedesktop.secrets` (`secret-service` / `gnome-keyring` / `kwallet6`, DH + AES-CBC session) + optional USB FIDO2 CTAP2 HID (`--features fido2`, `libudev`, `udev/70-arxiph-fido2.rules`). Headless Linux without Secret Service falls back to a `0o600` key file in the `0o700` config directory.
- **Pre-Hashed `clientDataHash` & Post-Quantum Passkeys (`crates/arxiph-core/src/passkey/`):**
  - Default `pq-passkeys` feature is ON, strictly preferring FIPS 204 `ML-DSA-65` (COSE `-49`) and `ML-DSA-44` (COSE `-48`) whenever advertised by the Relying Party in `pubKeyCredParams`.
  - Wave 5 `BLOCKER-1` eliminated cross-platform double-hashing across `arxiph-core` (`CLIENT_DATA_HASH_LEN = 32`, `validate_client_data_hash`, `is_valid_rp_id_syntax`, `android:apk-key-hash:` origin validation), `arxiph-ffi`, `arxiph-ipc`, `arxiph-app`, `arxiph-win-plugin`, Apple `CredentialProvider`, and Android `CredentialProviderActivity`.

---

## 4. Trust Boundary 3 — Send & Request Links + Branded Link Viewer (`arxiph-wasm`, `web/`, `link-core`)

Arxiph Sends (`LinkMode::View`, frozen snapshot `live: false`) and Requests (`LinkMode::Collect`) are served by Private Base's **Branded Link Viewer** on **`https://link.arxiph.com`** (`DEFAULT_LINK_BASE_URL = "https://link.arxiph.com/s/"`, overridable in config for tests; zero Arxiph server). Local `web/send/` and `web/request/` directories are offline WASM verification harnesses only.

### 4.1 Bearer Fragment & One-Way Request Invariants

- **`#1` Fragment Entropy & Scrubbing:** Every link carries a 32-byte random CSPRNG bearer secret `S` in the URL `#1<base64url>` fragment (never sent in HTTP requests). `arxiph-wasm` wraps `LinkFragmentV1` in `ZeroizingFragment` (`crates/arxiph-wasm/src/viewer.rs:36-42`), `link-core` zeroizes raw postcard decode buffers (`fragment.rs:219`), and web viewers scrub `window.location.hash` immediately via `history.replaceState`.
- **Browser Hardening Headers (Local Harnesses & Private Base Viewer):** `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex, nofollow`, strict CSP (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'none'; form-action 'none'; base-uri 'none'`), zero `innerHTML`/`localStorage`/`sessionStorage`.
- **One-Way Request Links (`CollectManifestV1`):** Pin the requester's ephemeral **X-Wing public key `pk_req`** inside an `ML-DSA-65 + Ed25519`-signed manifest; `sk_req` never leaves the requester's vault. Responder submissions (v1 cap: `LINK_COLLECT_MAX_SUBMISSION_BYTES = 32_764` B) are sealed to `pk_req` via `link_core::seal_collect_submission` so neither the relay nor another holder of the Request URL can read submitted answers.
- **Ephemeral Send Payloads (`crates/arxiph-store/src/sends/mod.rs`):** Only explicitly selected fields are copied into `send_payloads`; rows are hard-deleted immediately on creation failure, revocation, or `cleanup_expired()`.

### 4.2 Branded Link Viewer Honest Security Claim & Threat Matrix (`T1–T10`)

Aligned verbatim with `BaseDatum/privatebase@f51b6f8f:docs/contracts/branded-link-viewer.md §3`:

> "Your link page shows only a theme you signed. Private Base cannot change your theme for recipients while it serves the published viewer code, and any change to that code or to your theme that is shown to the public is detectable with `pb viewer verify`. A host that serves altered code to one specific recipient can read that recipient's link, as with any web page; recipients who need more should open links in your app."

In v1 (`ViewerReleaseKind::Theme`), only data-only theme JSON + PNG/WebP logos are developer-signed; the stock viewer JS/WASM is served by Private Base and reproducibly verifiable.

| ID | Adversary / Scenario | Security Outcome & Mitigation |
| :--- | :--- | :--- |
| **T1** | Network attacker | HTTPS/TLS; `#1` link fragment is never sent over HTTP. |
| **T2** | Stolen Private Base console session / API key (no developer signing key) | Cannot forge `SignedViewerReleaseV1` (offline `ML-DSA-65 + Ed25519` key) -> rejected (`E7826`). Key retirement or withdrawal visibly degrades to stock UI + `E7828` notice. |
| **T3** | Tampered platform DB / object storage (honest viewer JS) | Stock WASM verifies `SignedViewerReleaseV1` against `app_id` + `key_id` pinned in `/s/b/<app_id>/<key_id>/` and checks SHA-256 of every file -> rejects tampering, falls back to stock look + `E7828`. |
| **T4** | Host globally alters served viewer JS | Not preventable in a first-visit browser; **detectable externally** via reproducible `BUILD-INFO.txt` and `pb viewer verify <url>` + transparency log inclusion/consistency checks. |
| **T5** | Targeted viewer JS substitution to a single recipient (IP/time/link) | **Not detectable by that recipient's browser** (fundamental limit of web-delivered crypto UIs; SRI and SW TOFU do not defeat a malicious origin). Strongest mitigation: opening `/s/b/*` directly in the native Arxiph app via universal/app links (`/.well-known/{apple-app-site-association,assetlinks.json}`, tracked as Upstream Ask #5). |
| **T6** | Host serves an older, validly signed theme release (rollback) | Possible in v1; low impact (older visual palette/copy only; no code execution). Withdrawals are publicly logged. |
| **T7** | Split-view transparency log equivocation | `pb viewer verify` persists the last Signed Tree Head per app and requires RFC 6962 consistency proofs; isolated unmonitored recipients cannot detect split-view alone. |
| **T8** | Brand impersonation by another tenant | Signature proves `key_id` control, not legal identity. Mitigated by paid-plan gating (`E7827`), abuse takedown, and mandatory non-themeable attribution/report footer. |
| **T9** | Malicious theme attempting CSS exfiltration, hidden fields, or spoofed security copy | Prevented by `link_core::validate_theme`: data-only JSON (`#[serde(deny_unknown_fields)]`, zero JS/HTML/CSS/SVG/fonts), 19 typed CSS variables, WCAG AA `>= 4.5:1` contrast, NFC normalization, length caps, `https://`-only links, `textContent`-only DOM insertion. |
| **T10** | Developer viewer signing key loss or compromise | Loss: register a new key and update `BrandedViewerPin`. Compromise: attacker still needs upload rights (T2) or host collusion; retiring the key immediately triggers `E7828` on old pins. |

---

## 5. Trust Boundary 4 — Local IPC & Native Messaging (`arxiph-ipc`, `arxiph-native-host`, `arxiph-platform`, `arxiph-app`)

- **Transport & OS Peer Authentication (`crates/arxiph-platform/src/ipc/{security,peer,credentials}.rs`):**
  - **Unix:** Real (non-symlink) `0o700` parent directory owned by `geteuid()`, `0o600` socket rejecting pre-existing symlinks; peer verified before wire byte 0 via `SO_PEERCRED` (Linux) or `LOCAL_PEERCRED` + `LOCAL_PEERPID` (macOS, safe `nix` wrapper).
  - **Windows:** Protected pipe DACL `D:P(A;;GA;;;<USER_SID>)`; peer verified via `GetNamedPipeClientProcessId` -> `OpenProcess` -> `OpenProcessToken` -> `GetTokenInformation(TokenUser)` -> `EqualSid`.
  - **Pairing Credential Storage (`SEC-03` Fixed in Wave 5):** `credentials.rs:375-386` opens Unix credential files with `O_NOFOLLOW` and checks open-FD owner UID + `(mode & 0o077) == 0`; `credentials.rs:562-590` invokes `%SystemRoot%\System32\icacls.exe` pinned to `current_process_user_sid_string()` before writing secret bytes.
- **Post-Quantum Handshake & Framing (`crates/arxiph-ipc/src/{codec,pairing,session}.rs`):**
  - X-Wing (`KEM_ALG_XWING_V1 = 0x01`) pairing with 6-digit SAS verification + persistent OS-keyring-wrapped server seed (`desktop-ipc-store.enc`, `XChaCha20-Poly1305`).
  - Per-connection ephemeral X-Wing key agreement + `XChaCha20-Poly1305` (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`) with directional keys and strict monotonic 64-bit counter nonces (replay rejection).
  - 4-byte big-endian length-prefixed JSON wire frames strictly capped at `MAX_FRAME_BYTES = 1 MiB`; `FrameDecoder` bounds buffered memory to `4 + 2 * max_frame_bytes` and clears malformed frames on error.
- **Native Messaging Bridge (`crates/arxiph-native-host/src/framing.rs`):**
  - 4-byte native-endian WebExtension `stdin`/`stdout` framing capped at `MAX_NATIVE_FRAME_BYTES = 1 MiB` with `INITIAL_READ_CAPACITY_CAP = 64 KiB` and `Read::take(len)` bounded streaming.
  - Terminates X-Wing IPC on the native host side; long-term `PairingKey` bytes never enter the browser process.
- **Approval Lifecycle & Process Hardening (`SEC-01`, `SEC-02`, `SEC-04` Fixed in Wave 5):**
  - `crates/arxiph-app/src/desktop/ipc_server.rs:802-945`: `ItemGet` and `TotpCode` resolve non-deleted item metadata before prompting (zero pre-approval secret decryption), reject trashed items immediately, and re-verify `require_unlocked_vault` + `!is_deleted()` after approval.
  - `ipc_server.rs:699`: `IpcRequest::Lock` immediately invokes `approvals.cancel_all()` so pending prompts cannot succeed across a lock transition.
  - `harden_current_process()` (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `PT_DENY_ATTACH` on release macOS, `SetErrorMode` on Windows) runs at startup in `arxiph-app`, `arxiph-cli` (`arx` + `arxiph`), `arxiph-mcp`, `arxiph-native-host`, and `arxiph-win-plugin`.

---

## 6. Trust Boundary 5 — SSH Agent & Git Commit Signing (`arxiph-ssh`)

- **Fail-Closed Vault Coupling (`crates/arxiph-ssh/src/agent.rs`):**
  - Locked vault -> `request_identities()` returns empty list; `sign()` returns `AgentError::Failure`.
  - All agent mutation ops (`add_identity`, `remove_identity`, `remove_all_identities`, `lock`, `unlock`, `extension`) are unconditionally refused.
  - Private keys are never cached across signatures: `sign()` resolves metadata, drops the vault handle before awaiting `SshApprovalGate` (displaying key title, SHA-256 fingerprint, peer PID, payload SHA-256 digest, and classified purpose: Git `SSHSIG` / generic `SSHSIG` / SSH userauth / Unknown), re-verifies unlocked state and public-key equality, signs transiently, and zeroizes on drop.
- **RFC 8332 No-SHA-1 Enforcement & Wave 6 Advisory Elimination (`crates/arxiph-ssh/src/keys.rs`, `W6-DEPS`):**
  - Enforces `>= 2048`-bit RSA moduli, supports `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and RFC 8332 `rsa-sha2-256`/`rsa-sha2-512` (defaulting `flags == 0` to `rsa-sha2-512`), and strictly rejects legacy SHA-1 `ssh-rsa` and deprecated DSA.
  - Wave 6 `W6-DEPS` upgrades `ssh-key` to `0.7.1`, `ssh-agent-lib` to `0.7.0-rc.0`, `rsa` to `0.10.0`, and `sha2` to `0.11.3` (pulling `crypto-bigint 0.7.12 >= 0.7.6`), completely eliminating **`RUSTSEC-2023-0071`** (Marvin Attack in `rsa 0.9.10`) and **`RUSTSEC-2026-0387`** (constant-time timing defect in `crypto-bigint 0.5.5`) from the entire workspace.

---

## 7. Trust Boundary 6 — AI Agent Seats & Local MCP Server (`arxiph-agent`, `arxiph-mcp`)

- **Transport & Dependency Isolation (`crates/arxiph-mcp/src/server.rs`, `crates/arxiph-agent/Cargo.toml`):**
  - `rmcp = "=3.17.0"` is gated behind an off-by-default `mcp` feature on `arxiph-agent`, enabled exclusively by `arxiph-mcp` (zero edges in `arxiph-app`, `arxiph-ffi`, `arxiph-wasm`, `arxiph-cli`).
  - `stdio` or loopback-only (`127.0.0.1` / `::1`) Streamable HTTP; `allow_non_loopback == true` is unconditionally refused; HTTP transport enforces `Host` + `Origin` validation and constant-time BLAKE3 `pbseat_...` bearer auth (`agent_seat::mcp::mcp_http_auth_middleware`).
- **Fail-Closed Owner Approval & Concurrency Isolation (`crates/arxiph-mcp/src/{handler,approval}.rs`):**
  - `ArxiphMcpHandlerBuilder::new` defaults to `DenyAllApprover` + `DenyAllSecretResolver` with zero auto-approve flag.
  - Agent seats read only a dedicated Private Base `agent-seat` read-only SQLite scope copy excluding all secret columns (`wrapped_item_key`, `payload_ciphertext`).
  - `IpcOwnerApprover` checks scope membership + non-trashed state *before* prompting over X-Wing IPC (`IpcRequest::ApproveAgentDisclosure`), mandates a cloud-model disclosure warning whenever `model_disclosure` is remote/unknown or placement is hosted (`SeatDisclosureMetadata::default()` defaults to `AgentModelDisclosure::Unknown`), discloses strictly one approved field at a time, and records an `ML-DSA-65 + Ed25519` signed read receipt before returning bytes.
  - **Wave 5 `SEC-05` Fixed (`approval.rs:194-275, 427-446`):** Replaced the single shared `Option<StashedIpcSecret>` slot with per-`(ItemId, field)` FIFO `VecDeque` queues serialized under `secret_disclosure_lock`, eliminating cross-request secret racing on concurrent HTTP/pipelined MCP calls.

---

## 8. Trust Boundary 7 — MV3 Browser Extension (`extension/`)

- **Zero-Secret Content Script Isolation (`extension/src/content/`):** Verified statically by `extension/tests/content_security.test.ts` and `security_hardening.test.ts`: zero references to `WasmIpcClient`, `arxiph-wasm`, `ItemPayload`, `localStorage`, `sessionStorage`, `chrome.storage`, or `browser.storage`. `storage.local` holds only the non-secret `arxiph_paired_label`.
- **DOM & Iframe Phishing Defenses (`overlay.ts`, `detector.ts`, `index.ts`):**
  - Inline autofill menu renders inside a **Closed Shadow DOM** (`attachShadow({ mode: "closed" })`) showing non-secret `MatchCandidate` metadata only.
  - Rejects hidden/honeypot/zero-size/zero-opacity/aria-hidden/disabled/readOnly fields; requires `ev.isTrusted` clicks and an explicit opt-in checkbox on unencrypted `http://`.
  - **Wave 5 `SEC-EXT-01` Fixed:** `evaluatePopupFillFrameSecurity` rejects `sec.isCrossOriginFrame` on `APPLY_FILL_FROM_POPUP` broadcasts across `all_frames: true`.
  - **Wave 5 `SEC-EXT-05` Fixed:** `arxiph-fill-active` (`Ctrl/Cmd+Shift+L`) enforces `https://` or loopback URLs, opens the popup on locked/unpaired/0/ambiguous matches, and fills with `allowInsecureHttp: false` only on a unique secure match.
- **WebAuthn Hook & Concealed Clipboard (`passkey_hook.ts`, `popup/index.ts`, `background/service.ts`):**
  - **Wave 5 `SEC-EXT-02` Fixed:** Replaces hardcoded `userGesture: true` with live `navigator.userActivation?.isActive ?? false` (fail-closed).
  - **Wave 5 `SEC-EXT-04` Fixed:** Forwards WebAuthn PRF `extensions.prf.eval.{first,second}` inputs and parses `authData` from CBOR `attestationObject` via a depth-bounded pure-TS CBOR map lookup.
  - **Wave 5 `SEC-EXT-03` Fixed:** Routes popup generated-secret copies through `POPUP_COPY_GENERATED` -> desktop IPC `clipboard_copy` (`concealed: true`, `clear_after_secs: 30`), never bypassing explicit `user_denied`.

---

## 9. Trust Boundary 8 — Platform AutoFill & Passkey Extensions (`platforms/apple/`, `platforms/android/`, `arxiph-win-plugin`, `arxiph-ffi`)

- **Mobile FFI Isolation (`crates/arxiph-ffi/`):** Zero desktop crates (`rune`, `rmcp`, `arxiph-ipc`, `arxiph-ssh`, `arxiph-agent`, `arxiph-import`, `arxiph-watchtower`, `arxiph-win-plugin`, `interprocess`, `arboard`, `ctap-hid-fido2`). Wave 5 `SEC-07` fixed `reveal_credential` (`vault.rs:392`) and `generate_totp` (`vault.rs:469`) to reject trashed items (`is_deleted()`). Offloads `open_mobile` and all 4 `passkey_*` entrypoints onto a dedicated Tokio worker runtime with an **8 MiB per-thread stack** (`vault.rs:106`) to prevent `SIGBUS` stack overflows during `ML-DSA-65` keygen on 512 KiB Apple/Android extension threads (until Upstream Ask #4 heap-allocates `ML-DSA-65` temporaries).
- **Apple iOS / macOS (`platforms/apple/`):**
  - App Group (`group.com.basedatum.arxiph.vault`) & Data Protection Keychain Access Group (`$(AppIdentifierPrefix)com.basedatum.arxiph.shared`) enforce `Owner` (main app) vs `Reader` (`ArxiphCredentialProvider`, `network_enabled = false`) roles; unexpanded `$(...)` access groups are rejected at runtime.
  - **30 MiB AutoFill RSS DoS Boundary (`W6-APPLE-PERF` / `BP-32`):** Hard ceiling `AUTOFILL_MEMORY_BUDGET_BYTES = 31_457_280` B verified via `arxiph-autofill-rss-bench` + Mach `proc_pid_rusage(RUSAGE_INFO_V4)` (`ri_lifetime_max_phys_footprint` & `ri_resident_size`) exercising both `ML-DSA-65 (-49)` and `ES256 (-7)` passkeys.
  - Residual note: Swift `String` values crossing UniFFI live on ARC heap and cannot be deterministically zeroized; callers must never cache or log revealed secrets.
- **Android (`platforms/android/`):**
  - `WindowManager.LayoutParams.FLAG_SECURE` on `MainActivity` and `CredentialProviderActivity`; `android:allowBackup="false"` with explicit backup/extraction exclusion rules for vault DB, `-wal`, `-shm`, and `.privatebase-*`.
  - `ArxiphAutofillService` (API 26+) enforces `AutofillDomainResolver` (`TRUSTED_BROWSER_PACKAGES` allowlist) before trusting `AssistStructure.webDomain`; `ArxiphCredentialProviderService` (API 34+) validates `android:apk-key-hash:<sha256>` native origins and pre-hashed `clientDataHash`.
  - Residual note: Kotlin/JVM `String` values cannot be deterministically zeroized before GC; `Log.*` of secrets is forbidden.
- **Windows 11 Passkey Plugin (`crates/arxiph-win-plugin/`):**
  - `#![deny(unsafe_code)]` with all Win32/COM/`webauthn.dll` `unsafe` calls confined strictly to `#[cfg(windows)]` (`com_server.rs`, `webauthn_dll.rs`) with `// SAFETY:` comments.
  - Pure-Rust CTAP2 CBOR parser (`ctap.rs`) enforces `MAX_CTAP_CBOR_BYTES = 64 KiB`, trailing-byte rejection, duplicate integer-key rejection, 32-byte `clientDataHash`, 64-byte `user.id`/PRF salt caps, and delegates every passkey ceremony over X-Wing IPC to `arxiph-app` (never opening SQLite directly).

---

## 10. Trust Boundary 9 — Rune Desktop/Mobile UI & Watchtower (`arxiph-app`, `arxiph-watchtower`)

- **Rune UI Security Hygiene (`crates/arxiph-app/`):**
  - `#![forbid(unsafe_code)]` across the entire crate (including `src/bin/arxiph-ios-sim.rs` and all integration tests).
  - All password/secret inputs use `.secure()` (redacting accessibility trees and IME composition); secret wells paint fixed-length `CONCEALED_MASK` (no length oracle) until explicit reveal; `ZeroizingVaultState` drops and wipes decrypted UI view models on lock; clipboard copies route through `Tx::copy_secret` with 1 Hz countdown auto-clear.
  - Approval modals mount ahead of responsive shell fallbacks so `< 640 pt` Compact phone viewports never obscure security prompts (`W6-PHONE-UI` also ensures all 8 non-list inspectors, including Export Vault, are reachable with `>= 44 pt` touch targets and `2.0x` text-scale reflow).
  - **Honest Linux Screen-Capture Disclosure:** macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`) enforce window capture exclusion; X11/Wayland compositors do not provide an equivalent guarantee, so the UI explicitly surfaces `"Not Supported (Linux)"` + warning callout (`desktop/security.rs`).
- **Watchtower & Opt-In HIBP (`crates/arxiph-watchtower/src/hibp/mod.rs`):**
  - Zero network traffic during offline audits (weak/reused/expired/2FA/unsecured-HTTP checks).
  - Opt-in HIBP v3 Range check transmits only the 5-character uppercase hex SHA-1 prefix (`GET /range/{PREFIX5}`) with `Add-Padding: true` (`hibp/mod.rs:41`), discards `:0` dummy rows, compares the 35-char suffix in constant time (`subtle::ConstantTimeEq`), rejects non-loopback `http://` URLs, disables HTTP redirects, enforces `rustls` + `aws_lc_rs` + `prefer-post-quantum` (`NamedGroup::X25519MLKEM768` verified at `hibp/mod.rs:89`), and caps streaming response bodies at `MAX_HIBP_RANGE_RESPONSE_BYTES = 2 MiB` (`SEC-06`, `hibp/mod.rs:248-265`).

---

## 11. Trust Boundary 10 — Untrusted Import Parsers, Memory Safety & Supply Chain (`arxiph-import`, `deny.toml`, `.cargo/audit.toml`, `fuzz/`)

### 11.1 Untrusted Import Parser Attack Surface (`crates/arxiph-import/`)

All 12 inbound parsers operate strictly in RAM into `SecretString`/`SecretBytes` (never writing decrypted export files to disk) and enforce shared `ImportLimits` ceilings (`MAX_IMPORT_INPUT_BYTES = 256 MiB`, `MAX_IMPORT_ENTRIES = 50_000`, `MAX_IMPORT_GROUPS = 5_000`, `MAX_GROUP_DEPTH = 64`, `MAX_SINGLE_ATTACHMENT_BYTES = 64 MiB`, `MAX_TOTAL_ATTACHMENT_BYTES = 256 MiB` across cloned references):
- **ZIP Archives (`bitwarden::zip`, `onepassword`, `proton`):** Shared `zip_guard::SafeZipContents` enforces `MAX_ZIP_ENTRIES = 10_000`, `MAX_ZIP_ENTRY_BYTES = 64 MiB`, `MAX_ZIP_TOTAL_BYTES = 256 MiB`, `MAX_ZIP_COMPRESSION_RATIO = 100` (above 64 KiB threshold), 1 MiB preallocation cap, streaming `Read::take(cap + 1)` decompression against forged ZIP headers, `enclosed_name()` path-traversal rejection, symlink/directory skipping, and `buf.zeroize()` on error (`zip_guard.rs`).
- **JSON / CSV / KDBX / CXF:** See Section 15 for concrete per-parser bounds, verified guards, and Wave 7 hardening remediations (`FUZZ-01`..`FUZZ-16`).

### 11.2 Workspace `unsafe_code` Inventory (All 18 Workspace Crates + Standalone `fuzz/`)

Workspace lints (`Cargo.toml:19-26`) enforce `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `clippy::dbg_macro = "deny"`, and `clippy::undocumented_unsafe_blocks = "deny"`.

- **14 Pure-Rust `#![forbid(unsafe_code)]` Crates (Zero `unsafe`):** `arxiph-core`, `arxiph-crypto`, `arxiph-store`, `arxiph-ipc`, `arxiph-theme`, `arxiph-agent`, `arxiph-mcp`, `arxiph-app`, `arxiph-cli`, `arxiph-native-host`, `arxiph-wasm`, `arxiph-import`, `arxiph-watchtower`, `arxiph-ssh`.
- **3 OS/FFI `#![deny(unsafe_code)]` Boundary Crates (Scoped `#[allow(unsafe_code)]` + `// SAFETY:`):**
  - `arxiph-platform`: `hardening/mod.rs` (`setrlimit`, `prctl`, `ptrace`, `SetErrorMode`) and Windows `ipc/{peer,security}.rs`.
  - `arxiph-ffi`: Android JNI init (`android_jni.rs`) + UniFFI 0.31 proc-macro shims; `src/bin/arxiph-autofill-rss-bench.rs` uses `#![forbid(unsafe_code)]`.
  - `arxiph-win-plugin`: `#[cfg(windows)]` COM/`webauthn.dll` bindings (`com_server.rs`, `webauthn_dll.rs`) only; cross-platform `ctap.rs`/`handler.rs`/`ipc_bridge.rs` contain zero `unsafe`.
- **Tooling / Fuzzing (Not Shipped):** `xtask` (brand/token build tool); standalone `fuzz/` (`arxiph-fuzz`, excluded from root workspace; zero handwritten `unsafe`, macro expansion solely from `libfuzzer-sys 0.4.13`).

### 11.3 Supply-Chain Provenance & Upstream Advisory Tracking (`deny.toml`, `.cargo/audit.toml`)

- **License & Source Controls (`deny.toml`):** Permissive OSI allowlist only (zero GPL/AGPL/LGPL/SSPL/BUSL across 983 workspace crates); denies unknown registries and unknown git sources (only `crates.io`, `BaseDatum/privatebase.git@f51b6f8f`, and `anomalyco/rune.git@9f5126a8` allowed).
- **CI Workflow Pinning (`W6-CI-MATRIX`):** Every `uses:` step under `.github/workflows/*.yml` is pinned to a verified 40-character commit SHA with minimal `contents: read` permissions.
- **Wave 6 Advisory Status (2 Eliminated Locally, 3 Upstream-Tracked):**
  - **Eliminated (`W6-DEPS`):** `RUSTSEC-2023-0071` (`rsa 0.9.10` -> `0.10.0`) and `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5` -> `0.7.12`).
  - **Upstream-Blocked (Documented Ignores in `deny.toml` & `.cargo/audit.toml`):**

| Advisory ID | Crate & Version | Root Cause Chain | Risk & Scope | Removal Trigger |
| :--- | :--- | :--- | :--- | :--- |
| **`RUSTSEC-2026-0740`** | `zbus 4.4.0` | `privatebase@f51b6f8f` -> `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` | Linux local session D-Bus peer DoS only; same-UID local only; macOS/Windows/iOS/Android/wasm32 unaffected | Remove when `BaseDatum/privatebase` upgrades `secret-service`/`keyring` to `zbus >= 5.19.2` (or `oo7`) |
| **`RUSTSEC-2026-0724`** | `zbus 4.4.0` | Same `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` chain | Unknown D-Bus header disconnects client; fail-closed on Linux local session bus; no secret disclosure | Same upstream Private Base bump |
| **`RUSTSEC-2026-0741`** | `zvariant 4.2.0` | Same chain -> `zbus 4.4.0` -> `zvariant 4.2.0` | Untrusted GVariant `Value` memory/panic DoS; Arxiph connects only to the user's local `org.freedesktop.secrets` daemon on Linux | Same upstream Private Base bump (`zvariant >= 5.15.2`) |

---

## 12. Trust Boundary 11 — Handles, Contacts & Share-by-Handle (`arxiph-core`, `arxiph-store`, `arxiph-agent`, `arxiph-cli`, `arxiph-app`)

Arxiph's handles, contacts, and share-by-handle capabilities run strictly client-side over Private Base's `pb.handles()` and `pb.contacts()` APIs (`BaseDatum/privatebase@9f0ea853`) with **zero Arxiph server component**. Optional Private Base sign-in never gates local vault unlock. Contacts, pins, trust state, outbox, and received deliveries live in Private Base's encrypted synced engine tables; Arxiph's synced `contact_labels` and `contact_deliveries` tables are encrypted at rest with the vault and explicitly listed in `arxiph-agent`'s `FORBIDDEN_TABLES` so AI agent seats can never read contact metadata.

- **Client-side policy & display isolation:** Handle policy (`arxiph_core::handles`), delivery note framing (`ax1;` ≤ 280 bytes), and QR classification (`arxiph_core::contact_qr`) are pure, `wasm32`-clean, `#![forbid(unsafe_code)]` Rust. Agent addresses (`@<handle>-agent`) rely on Private Base syntax forbidding `-` in directory handles; Arxiph additionally refuses `_agent` claims client-side and derives the "For your agents" badge solely from `a=1` in an authenticated contact delivery, never from a handle string.
- **No secret/PII leakage:** Handles, contact IDs, fingerprints, 60-digit security codes, contact links, link URLs, intros, and note text are redacted in `Debug`, omitted from `tracing`/error `Display`/CLI stderr, and excluded from Rune widget keys (`--tree` dumps). Access-granting URLs and QR payloads are wrapped in `SecretString`.
- **Rate limits & auditability:** "Check" and "Find" execute only on explicit user press (never in the background and never auto-retried on `E6208`/`E6209`). Handle and contact lifecycle mutations emit structured `ActivityAction` audit events carrying only non-secret identifiers (`contact_id`, `kind`, `for_agent`).

| # | Threat | Defence in Arxiph + Private Base | Residual |
| :--- | :--- | :--- | :--- |
| **H-T1** | **Impersonation at first contact** (directory returns an attacker key for `@alice`). | PB verifies VRF, prefix-tree, log-inclusion and consistency proofs under the hybrid-signed tree head pinned to the hosted operator root (`HOSTED_HANDLE_LOG_ROOT_FINGERPRINT`); Alice's devices self-monitor daily. Arxiph shows the 60-digit code on first lookup and labels the contact "Not verified" until compared; share modal warns on unverified recipients. | Between a forged epoch and Alice's next monitor run (≤ 24 h), an unverified sender may connect to an attacker. Comparing codes removes it. |
| **H-T2** | **Handle squatting** | Platform reserved list, developer blocked list (`arxiph`, `arxiph_support`, `arxiph_team`, `privatebase_support`, `arxiph*`), one handle per signed-in user, 5 claim cycles / 30 days, hold period. | First come, first served within limits. |
| **H-T3** | **Reuse after release** (someone claims Sky's old handle). | Contacts are pinned to keys, never handles; PB bumps the generation and Arxiph shows `OwnerChanged` ("now belongs to someone else"); 30-day hold; contact links pin the fingerprint. | Someone who never connected and only remembers the handle may reach the new owner after the hold. |
| **H-T4** | **Directory equivocation** (split view). | PB tree-head gossip in requests/accepts and weekly beacons; `E6214` pauses new lookups; Arxiph surfaces `DirectoryInconsistent` in Settings › Account with the PB evidence status. | Two users who never exchange heads can be split. |
| **H-T5** | **Key substitution after first contact** | Every envelope is signed by the pinned key; non-continuous change blocks delivery (`E6219`) until the user acknowledges in the key-change modal; continuity rotations still flip trust to "Key changed" in Arxiph. | A user who clicks "Accept new code" without comparing accepts the risk; the modal says so. |
| **H-T6** | **Enumeration / lookup privacy** | Exact match only; blind tokens (200/day) hide which user looked up whom; PB stores VRF labels, not handles. Arxiph never batch-resolves (one lookup per explicit user action; no background resolve of contacts). | The operator sees the looked-up handle, time and IP. ECVRF is classical (privacy of the label set only). |
| **H-T7** | **Spam / unsolicited shares** | Consent: only a connect request reaches a stranger; requests carry a blind connect token (20/day), ≤ 280-byte intro, silent decline, key-based block; nothing is auto-accepted (`auto_accept_offers_from_contacts = false`); Inbox never auto-saves; agent deliveries always need owner approval. | Sybil accounts within quotas. |
| **H-T8** | **Human posing as an agent** | `-agent` addresses are not claimable (PB syntax); Arxiph refuses `_agent` nicknames; agent badge comes only from `a=1` deliveries of an existing contact, never from a string. | A non-Arxiph client using Arxiph's app id could claim `x_agent`; it gains no badge. |
| **H-T9** | **Malicious delivery content** | Received links are validated by PB (`E6220`) and opened with `pb.open_link_with` only on user action; payload decoded by the existing strict `decode_send_payload_json`; file Sends only open in the browser; titles from notes are untrusted display text (length-capped, no markup). | The sender's own data can be misleading. |
| **H-T10** | **Metadata on the relay** | Connect requests go to a rendezvous derivable from the public card; after acceptance, pairwise rendezvous ids are known only to the two contacts. | IP/timing visible to the relay operator. |
| **H-T11** | **Server-held sealed key envelope from passkey sign-up** | Only when the user chooses passkey sign-up; sealed under the passkey PRF; Arxiph discloses it (`ACCOUNT_PASSKEY_NOTE`); email sign-in avoids it. | Loss of the passkey plus compromise of PB hosted auth is needed to exploit; still a new server-held artifact. |
| **H-T12** | **Rate-limit exhaustion** | `E6209` / `E6210` shown with plain text; Arxiph never retries a directory call in a loop; "Check" is debounced to one call per explicit press. | — |
| **H-T13** | **Compromised own device** | PB rotates the contact key on device removal (`rotate_on_device_removal = true`); "Reset my security code" available. | Until removal the device can act as the user. |

---

## 13. Post-Quantum vs Classical Cryptography Register

Canonical public inventory: [`docs/crypto-inventory.md`](crypto-inventory.md) (**38 inventoried primitives** across `crates/` and pinned `BaseDatum/privatebase@9f0ea853`: **16 post-quantum, 9 hybrid, 13 classical with documented external-standard or pending-upstream reasons; 0 unexplained classical paths in Arxiph**). External audit scope: [`docs/audit-brief.md`](audit-brief.md).

### 13.1 Post-Quantum & Hybrid Primitives (All Arxiph-Controlled Protocols)

- **Vault Security Level (`crates/arxiph-crypto/src/profile.rs`, `crates/arxiph-store/src/security_level.rs`):**
  - **`CNSA 2.0` (Default for new vaults):** Pure FIPS 203 **ML-KEM-1024** HPKE recipient wrap (`RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm = 0x02`, HKDF-SHA384 + AES-256-GCM, 1,568 B encapsulation) and pure FIPS 204 **ML-DSA-87** signatures (`SignatureAlgorithm::MlDsa87 = 0x12`, 2,592 B verifying key, 4,627 B signature).
  - **`Standard` (Hybrid):** **X-Wing** (`X25519 + ML-KEM-768`, `RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 = 0x01`, `draft-connolly-cfrg-xwing-kem-09`, non-contributory rejection) and RFC 10073 strict AND-gate composite **`ML-DSA-65 + Ed25519`** (`SignatureAlgorithm::MlDsa65Ed25519 = 0x01`).
  - Shared vaults merge `vault_meta.security_level` monotonically to the strictest level (`Ranked(["standard", "cnsa_2_0"])`). Upgrading a vault re-wraps item keys, re-signs audit metadata, and refuses with the list of incompatible devices/seats until re-enrolled.
- **Local IPC & Request Sealing:** X-Wing (`KEM_ALG_XWING_V1 = 0x01`) across local desktop IPC (`arxiph-ipc`), Emergency Access envelopes, and Request link responder sealing (`link_core::seal_collect_submission`).
- **Private Base Share Message Stream Certificates (`a823511f`):** Chain signing keys are certified by `ML-DSA-65 + Ed25519` hybrid chain certificates (`sealed_envelope::message_chain_cert`).
- **Symmetric / Hashing / KDF (Grover-Safe 256-bit):** `XChaCha20-Poly1305`, `AES-256-GCM`, `AES-256-GCM-SIV`, `BLAKE3` (`zeroize`), `SHA-384`/`SHA-512`/`SHA-256`, `HKDF-SHA384`/`HKDF-SHA256`, `Argon2id` (`64 MiB` desktop / `19 MiB` mobile), OS CSPRNG (`getrandom`).
- **Post-Quantum Website Passkeys (`crates/arxiph-core/src/passkey/authenticator.rs`):** `pq-passkeys` ON by default; `make_credential` actively prioritizes `ML-DSA-65 (-49)` -> `ML-DSA-87 (-50)` -> `ML-DSA-44 (-48)` ahead of classical COSE algorithms regardless of RP ordering, and records the selected algorithm on every passkey.
- **Post-Quantum TLS 1.3 (`arxiph-proxy` & `arxiph-watchtower`):** Local loopback CA/server links between Arxiph and local agents remain strictly PQ-only TLS 1.3. For upstream third-party APIs and HIBP, **`CNSA 2.0`** (`SECP384R1MLKEM1024`/`MLKEM1024` + `TLS13_AES_256_GCM_SHA384`) and per-endpoint `require_pq` strictly refuse classical-only servers with an actionable error naming the host and how to allow fallback; **`Standard`** mode offers ML-KEM hybrid groups first, permits `X25519`/`P-256`/`P-384` TLS 1.3 fallback for legacy APIs, records the negotiated group per connection, and flags classical fallbacks in proxy audit logs and Quantum exposure.

- **Handles & Contacts (`privatebase::handles`, `privatebase::contacts` @ `9f0ea853`):** Hybrid composite `Ed25519 + ML-DSA-65` signatures for contact identity cards, bindings, requests, accepts, envelopes, and directory transparency-log tree heads/config; `X-Wing` HPKE + `XChaCha20-Poly1305` sealing for contact requests, accepts, envelopes, and share offers; `BLAKE3` derive-key for 60-digit security codes and verification QR payloads; `XChaCha20-Poly1305` with `BLAKE3`-derived key from 32-byte entropy for contact links; and strict PQ-only TLS 1.3 (`X25519MLKEM768`, `FirstPartyPqOnlyTls13`) to the handle directory and hosted auth endpoints.

### 13.2 Approved Classical Exceptions & Pending Private Base Paths

Every remaining classical primitive is either mandated by an external standard/OS API (and surfaced in **Quantum exposure** when it relies on classical public-key crypto) or explicitly flagged as a named/pending Private Base path:

| Subsystem | Classical Primitive(s) | Classification & Mandating Standard / Status | Containment & Visibility |
| :--- | :--- | :--- | :--- |
| **Website & OS Passkeys** | `ES256 (-7)`, `EdDSA (-8)`, `Ed25519 (-19)`, `ES384 (-35)`, `ES512 (-36)`, `RS256 (-257)` | **Classical** — External RPs & OS brokers rarely advertise ML-DSA yet | `pq-passkeys` ON by default; prioritizes `-49`/`-50`/`-48` whenever offered; flagged `Classical` in Quantum exposure with `Rotate` action when PQ option exists; private keys stored inside PQ-encrypted vault |
| **OpenSSH Agent & Git `SSHSIG`** | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, RFC 8332 `rsa-sha2-256`/`rsa-sha2-512` | **Classical** — OpenSSH `PROTOCOL.agent`, `PROTOCOL.sshsig`, RFC 8332 (Ed25519 & P-256 on USG 2026-12-30 accelerated migration list) | SHA-1 `ssh-rsa` & DSA strictly rejected; `SshKeygenAlgorithm::EcdsaP384` added for P-384 rotation; all SSH keys flagged `Classical` in Quantum exposure |
| **FIDO2 / CTAP2 Hardware Keys** | `ECDSA P-256` (`ES256`) | **Classical** — Current FIDO2/CTAP2 authenticator hardware | Surfaced as `Classical` in Quantum exposure; sole-factor refusal (`E2007`) and double-ceremony PRF verification enforced |
| **Local Proxy CA (`arxiph-proxy`)** | `ECDSA P-384` (`PKCS_ECDSA_P384_SHA384`) loopback X.509 certs | **Classical leaf cert paired with strict PQ TLS 1.3 KX** — Local HTTP/mTLS clients require X.509 cert verification | Upgraded from P-256 to P-384 (compliant with USG P-384/P-521 exception); strictly loopback-only, ephemeral per-host certs, strict hybrid-only TLS 1.3 KX |
| **HIBP Range API** | `SHA-1` (first 5 hex chars only) | **Classical hash** — HIBP Pwned Passwords v3 Range API | Opt-in only; `Add-Padding: true`; strict hybrid-only PQ TLS 1.3 (no classical fallback); 35-char suffix never leaves device |
| **Third-Party Import / Export** | Bitwarden EncString v2, KeePass KDBX4, 1PUX, Proton Pass, Dashlane, FIDO CXF | **Classical** — External vault interchange formats | Strictly in-memory zeroizing buffers; immediately re-encrypted into Arxiph PQ vault |
| **OS Keystores** | Apple Secure Enclave / Keychain, Android `AndroidKeyStore` AES-256-GCM, Windows Hello / TPM KSP, Linux Secret Service | **Classical OS API** — Hardware-backed local wrapping | Defense-in-depth local wrap; vault ciphertext & sync remain independently protected by 256-bit AEAD + PQ primitives |
| **Private Base Share Message Ratchet (`a823511f`)** | Per-frame `Ed25519` (`sealed_envelope::message_frame`, 64 B sig) | **Classical (named exception)** — Owner-ruled exception while chain certs use `ML-DSA-65 + Ed25519` | Explicitly listed in Quantum exposure and `docs/crypto-inventory.md`; dynamically probed via `MESSAGE_FRAME_SIG_LEN` |
| **Private Base Relay & Virtual Device (`a823511f`)** | TLS 1.3 `default_provider()` (prefers `X25519MLKEM768` but allows classical fallback) + `Ed25519` `HelloV4` / VD proofs | **`classical (pending Private Base)`** — Upstream relay wire v6 / strict hybrid-only TLS pending | Explicitly surfaced in Quantum exposure; warns (never fakes PQ-only) until Private Base exposes strict hybrid-only handshake |
| **Private Base P2P (`iroh 1.7.0`, `a823511f`)** | QUIC TLS 1.3 (prefers `X25519MLKEM768` without strict refusal toggle) + `Ed25519` `PeerId` | **`classical (pending Private Base)`** — Upstream strict hybrid-only iroh transport pending | Explicitly surfaced in Quantum exposure; capability-probed so future re-pin flips status automatically |
| **Handle labels (Private Base)** | `ECVRF-EDWARDS25519-SHA512-TAI` | **Classical (named exception)** — No standard PQ VRF; protects only privacy of the handle set in the public log, never which key a handle maps to | Not user key material; documented here and in `docs/crypto-inventory.md` |
| **Lookup and connect tokens (Private Base)** | RFC 9474 blind RSA | **Classical (named exception)** — Quota metering only; unlinkability is unconditional, forgery only abuses quota | Not user key material; documented here and in `docs/crypto-inventory.md` |
| **Private Base sign-in passkey** | WebAuthn `ES256`/`EdDSA` | **Classical (external standard)** — Platform authenticators do not offer ML-DSA; authenticates the directory session only, not vault data | Surfaced in Quantum exposure as `"Sign-in passkey: classical"` when signed in with a passkey |

*Note: TOTP / HOTP (`HMAC-SHA1/256/512`), AWS SigV4 (`HMAC-SHA256`), and Postgres/Redis `SCRAM-SHA-256` (`PBKDF2-HMAC-SHA256`) are symmetric MAC/KDF primitives with no public-key quantum exposure and are NOT flagged in Quantum exposure.*

---

## 14. Wave 5 Audit Findings Disposition Roll-Up

All High, Medium, and Low findings identified in the Wave 5 baseline (`docs/security/threat-model.md §7`) were remediated and verified in `lane-reports/W5-INTEGRATION.md §3`:
- **Extension (`SEC-EXT-01`..`SEC-EXT-05`):** All 5 fixed and verified by `extension/tests/security_hardening.test.ts`.
- **Workspace Crates (`SEC-01`..`SEC-08`, `SEC-11`):** All 9 fixed and verified by `ipc_hardening.rs`, `ipc_credentials.rs`, `mcp_server.rs`, `hibp_mock.rs`, `e2e_mobile_ffi.rs`, `travel_mode.rs`, and `win_plugin_protocol.rs`.
- **Carry-Forward Informational Items:** `SEC-10` (Compact `< 640 pt` phone inspector reachability) is remediated in Wave 6 by `W6-PHONE-UI`; `SEC-09` (Safari 15.4–16.3 `"persistent": false` compatibility key) remains intentionally retained until Safari `< 16.4` is dropped.

---

## 15. Fuzzing & Parser Hardening Findings Table (`fuzz/`)

Four standalone `cargo-fuzz` (`libfuzzer-sys 0.4.13`) harnesses (`import_parsers`, `ipc_framing`, `cbor_authdata`, `share_link_decoding`) plus 45 valid and adversarial seed fixtures (`fuzz/corpus/`) cover every untrusted parser surface. The table below records every verified guard and discovered parser defect across all four parser families:

| ID | Target / Parser | Input Vector / Class | Current Guard / Behavior | Severity | Status | Evidence / File:Line |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **FUZZ-01** | `import_parsers` (`parse_totp` shared by Bitwarden JSON/CSV/ZIP, 1PUX, Proton, Dashlane, Browser CSV, Generic CSV, KeePass) | Multi-byte UTF-8 TOTP string whose byte offset `8` or `10` falls inside a multi-byte codepoint (e.g., `"€€€€"` = 12 B or `"€€€"` = 9 B) | **Fixed in Wave 6 Integration:** Replaced raw byte slicing (`trimmed[..10]`, `trimmed[..8]`) with char-boundary-safe `trimmed.get(..10).is_some_and(\|p\| p.eq_ignore_ascii_case("otpauth://"))` and `trimmed.get(..8)...`, with regression test `parse_totp_handles_multibyte_utf8_without_panicking`. | **High** | **Fixed (Wave 6 Integration)** | `crates/arxiph-import/src/util.rs:65-77,378-386` |
| **FUZZ-02** | `import_parsers` (`keepass::import_kdbx` / `keepass 0.18.14`) | Crafted KDBX3/KDBX4 header with extreme KDF rounds/memory (`AesKdf.rounds: u64::MAX`, `Argon2Kdf.memory`/`iterations`) or post-unlock GZip bomb in inner XML payload | **Fixed in Wave 7 (`W7-IMPORT-HARDENING`):** Added pre-parse validator `keepass::guard::prevalidate_keepass` before `keepass::Database::parse` enforcing `MAX_IMPORT_INPUT_BYTES` (256 MiB), KDB1 group/entry/rounds ceilings, KDBX3/KDBX4 TLV field/total header caps (`1 MiB` / `2 MiB`), KDBX AES-KDF (`<= 2_000_000` rounds) and Argon2d/Argon2id (`<= 256 MiB`, `<= 32` iters, `<= 16` lanes) ceilings, plus bounded streaming GZip decompression (`flate2::read::GzDecoder::take(MAX_KDBX_DECOMPRESSED_BYTES + 1)` with 64 MiB cap into `Zeroizing` scratch buffers) across AES-256/Twofish/ChaCha20 outer streams. | **Medium** | **Fixed (Wave 7)** | `crates/arxiph-import/src/limits.rs`; `crates/arxiph-import/src/keepass/guard.rs`; `crates/arxiph-import/src/keepass/mod.rs`; `crates/arxiph-import/tests/hardening_caps.rs` |
| **FUZZ-03** | `import_parsers` (`bitwarden::parse_bitwarden_encrypted_json`) | Untrusted Bitwarden encrypted JSON specifying maximal KDF header parameters (`kdfType=1, kdfMemory=1024, kdfIterations=100` or `kdfType=0, kdfIterations=10_000_000`) | **Fixed in Wave 7 (`W7-IMPORT-HARDENING`):** Tightened interactive KDF caps in `bitwarden/crypto.rs` to `MAX_PBKDF2_ITERATIONS = 2_000_000`, `MAX_ARGON2_MEMORY_MIB = 256`, `MAX_ARGON2_ITERATIONS = 16`, and `MAX_ARGON2_PARALLELISM = 16`, returning `ImportError::ResourceLimitExceeded` before executing any KDF work, alongside uniform `ImportLimits` caps across Bitwarden JSON, Encrypted JSON, CSV, and ZIP. | **Low** | **Fixed (Wave 7)** | `crates/arxiph-import/src/bitwarden/crypto.rs`; `crates/arxiph-import/src/bitwarden/{json,csv,zip}.rs`; `crates/arxiph-import/src/limits.rs`; `crates/arxiph-import/tests/hardening_caps.rs` |
| **FUZZ-04** | `import_parsers` (`onepassword::import_1pux`, `proton::import_proton_zip`, `bitwarden::parse_bitwarden_zip`) | ZIP archive containing one moderate attachment (e.g., 10 MiB) referenced thousands of times in `export.data` / `data.json` | **Fixed in Wave 7 (`W7-IMPORT-HARDENING`):** Enforced shared `ImportLimits::track_attachment` (`MAX_SINGLE_ATTACHMENT_BYTES = 64 MiB`, cumulative `MAX_TOTAL_ATTACHMENT_BYTES = 256 MiB`) BEFORE every cloned attachment allocation in 1PUX, Proton Pass, Bitwarden ZIP, and KeePass, immediately returning `ImportError::ResourceLimitExceeded` on shared-attachment RAM amplification; also added `MAX_ZIP_COMPRESSION_RATIO = 100` to `zip_guard.rs`. | **Low** | **Fixed (Wave 7)** | `crates/arxiph-import/src/limits.rs`; `crates/arxiph-import/src/onepassword/mod.rs`; `crates/arxiph-import/src/proton/mod.rs`; `crates/arxiph-import/src/bitwarden/zip.rs`; `crates/arxiph-import/src/zip_guard.rs` |
| **FUZZ-05** | `import_parsers` (`proton::import_proton_zip`) | Malformed passkey entry inside Proton Pass `data.json` (`key` not valid COSE/PKCS#8, oversized `credentialId`, or invalid `rpId`) | **Fixed in Wave 7 (`W7-IMPORT-HARDENING`):** Hardened `parse_proton_passkey` to validate `is_valid_rp_id_syntax`, convert PKCS#8 DER private keys to canonical CBOR `COSE_Key` via `RustCryptoSecretKey::from_pkcs8` (with raw `CoseKey` fallback and explicit zeroization), and run `StoredPasskey::validate()`, skipping malformed entries with an `ImportWarning { code: "proton_invalid_passkey", .. }` at import time. | **Low** | **Fixed (Wave 7)** | `crates/arxiph-import/src/proton/mod.rs`; `crates/arxiph-import/src/limits.rs`; `crates/arxiph-import/tests/hardening_caps.rs` |
| **FUZZ-06** | `import_parsers` (`keepass::import_kdbx`) | Deeply nested `<Group>` hierarchy in a KDBX XML tree | **Fixed in Wave 7 (`W7-IMPORT-HARDENING`):** Added explicit `depth: usize` parameter to `walk_group` enforcing `MAX_GROUP_DEPTH = 64` (plus `MAX_IMPORT_GROUPS = 5_000` and `MAX_IMPORT_ENTRIES = 50_000`), returning `ImportError::ResourceLimitExceeded` before stack exhaustion. | **Low** | **Fixed (Wave 7)** | `crates/arxiph-import/src/keepass/mod.rs`; `crates/arxiph-import/src/limits.rs` |
| **FUZZ-07** | `import_parsers` (`zip_guard::SafeZipContents` — Bitwarden ZIP, 1PUX, Proton ZIP) | ZIP bombs (forged uncompressed sizes), >10k entries, path traversal (`../escape.txt`, absolute paths, NUL), POSIX symlinks (`S_IFLNK`) | Enforces `MAX_ZIP_ENTRIES = 10_000`, `MAX_ZIP_ENTRY_BYTES = 64 MiB`, `MAX_ZIP_TOTAL_BYTES = 256 MiB`, `MAX_ZIP_COMPRESSION_RATIO = 100` (above 64 KiB threshold), 1 MiB preallocation cap, streaming `(&mut file).take(cap + 1)`, `file.enclosed_name()` rejection, symlink/dir skipping, and `buf.zeroize()` on error/overflow. | **Info** | **Mitigated / Verified** | `crates/arxiph-import/src/zip_guard.rs` |
| **FUZZ-08** | `import_parsers` (Bitwarden JSON, 1PUX `export.data`, Proton `data.json`, Dashlane JSON, FIDO CXF JSON) | Deeply nested JSON objects/arrays (`[[[[...]]]]`) or malformed UTF-8 / BOM prefixes | `serde_json::from_slice` enforces its default 128-level recursion limit (returning `MalformedInput` cleanly without stack overflow); UTF-8 BOM stripped safely via `strip_prefix`; all CSV parsers use `csv::ReaderBuilder::flexible(true)` returning errors deterministically; all 12 importers enforce `ImportLimits` input/entry/group caps. | **Info** | **Mitigated / Verified** | `crates/arxiph-import/src/bitwarden/json.rs`; `onepassword/mod.rs`; `proton/mod.rs`; `dashlane/mod.rs`; `cxf/mod.rs`; `browser_csv/mod.rs`; `csv_generic/mod.rs` |
| **FUZZ-09** | `ipc_framing` (`arxiph-ipc::codec`) | Zero-length prefix (`0x00000000`), oversized prefix (`> 1 MiB`, `u32::MAX`), wrong `"v"`, trailing bytes, fragmented/adversarial chunk streaming | `parse_length_prefix` rejects `0` (`EmptyFrame`) and `> MAX_FRAME_BYTES` (1 MiB) before allocation; `decode_frame` rejects trailing bytes and wrong `PROTOCOL_VERSION`; `FrameDecoder::push` caps buffer at `4 + 2 * max_frame_bytes` and `try_decode_next` clears buffer on `EmptyFrame` / `FrameTooLarge`. Fuzz target asserts round-trip and buffer-cap invariants. | **Info** | **Mitigated / Verified** | `crates/arxiph-ipc/src/lib.rs:36`; `crates/arxiph-ipc/src/codec.rs:57-110,182-226` |
| **FUZZ-10** | `ipc_framing` (`arxiph-native-host::framing`) | Truncated 1–3 B header, `u32::MAX` length prefix, 1 MiB header followed by immediate EOF, `EINTR` short reads | Rejects `len > MAX_NATIVE_FRAME_BYTES` (1 MiB) with `InvalidData` prior to allocation; caps initial `Vec::with_capacity` at `INITIAL_READ_CAPACITY_CAP` (64 KiB) so forged 1 MiB headers + EOF cannot force 1 MiB allocations; uses `reader.by_ref().take(len as u64)` and validates exact payload byte count. | **Info** | **Mitigated / Verified** | `crates/arxiph-native-host/src/lib.rs:30`; `crates/arxiph-native-host/src/framing.rs:21,30-81` |
| **FUZZ-11** | `cbor_authdata` (`arxiph-win-plugin::ctap`, `ciborium 0.2.2`) | Oversized CTAP2 CBOR (`> 64 KiB`), deeply nested CBOR arrays/maps (`\x81` x 300), forged CBOR length headers, trailing bytes, duplicate integer map keys, malformed `clientDataHash`/`user.id`/PRF salts | Enforces `MAX_CTAP_CBOR_BYTES = 64 KiB` before decode, rejects trailing bytes (`consumed != bytes.len()`), rejects duplicate integer keys via `BTreeSet`, enforces `CLIENT_DATA_HASH_LEN == 32`, `MAX_USER_ID_LEN == 64`, `MAX_PRF_SALT_LEN == 64`, and `MIN_AUTH_DATA_LEN == 37`. `ciborium 0.2.2` enforces a 256-level recursion cap (`Error::RecursionLimitExceeded`) and streams byte/text chunks via a 4 KiB scratch buffer (no prealloc OOM from forged CBOR lengths). | **Info** | **Mitigated / Verified** | `crates/arxiph-win-plugin/src/lib.rs:73`; `crates/arxiph-win-plugin/src/ctap.rs:28-40,183,211,651-703`; `ciborium-0.2.2/src/de/mod.rs:63,341-413,847` |
| **FUZZ-12** | `cbor_authdata` (`arxiph-win-plugin::ctap`) | Malformed `rpId` syntax (e.g., `example..com`, `a:b:c`, empty labels) or duplicate text keys in nested CTAP2 maps (`rp`, `user`, `options`, `extensions`) | **Fixed in Wave 7 (`W7-WINDOWS`):** `origin_from_rp_id` enforces `arxiph_core::uri::is_valid_rp_id_syntax` before IPC dispatch, and `find_text_entry` rejects duplicate text keys in nested CTAP2 CBOR maps (`rp`, `user`, `options`, `extensions`). Adversarial corpus seeds added under `fuzz/corpus/cbor_authdata/09_*` and `10_*`. | **Low** | **Fixed (Wave 7)** | `crates/arxiph-win-plugin/src/ctap.rs`; `fuzz/corpus/cbor_authdata/09_adversarial_nested_dup_text_keys`; `fuzz/corpus/cbor_authdata/10_adversarial_public_suffix_rpid` |
| **FUZZ-13** | `cbor_authdata` (`passkey-types 0.6.1` `AuthenticatorData::from_slice` & `passkey-crypto` `CoseKey::from_slice`) | Truncated `< 37` B `authenticatorData`, `u16::MAX` `credential_id` length prefix on short input, trailing garbage bytes after valid `authData` | Rejects `< 37` B inputs immediately; `cred_len` is `u16` (max 65,535 B allocation, bounded); `CoseKey` uses `ciborium` (256-level recursion cap). However, `AuthenticatorData::from_slice` does not reject unconsumed trailing bytes when `Flags::AT`/`Flags::ED` are unset (upstream `passkey-types 0.6.1` behavior; callers parsing strict attestation objects should also verify total byte consumption). | **Low** | **Documented (Upstream)** | `passkey-types-0.6.1/src/ctap2/attestation_fmt.rs:165-198,286-295` |
| **FUZZ-14** | `share_link_decoding` (`link_core::decode_link_url`, `arxiph_wasm::viewer::parse_link_fragment_json`) | Oversized URLs (`> 2,048` chars), invalid version prefixes, unknown or conflicting `COLLECT` + `EDIT`/`LIVE`/`JOINABLE` flag bits, trailing postcard bytes, secret-leak probing in metadata/errors | Enforces `LINK_MAX_URL_CHARS = 2_048`, `VALID_FLAGS_MASK`, `COLLECT_FORBIDDEN_FLAGS`, zero trailing postcard bytes, `raw.zeroize()` on decode, and `ZeroizingFragment` drop wipe. Fuzz target asserts 32-byte bearer secret never appears in output JSON or error strings. | **Info** | **Mitigated / Verified** | `privatebase@9ad18789:crates/link-core/src/fragment.rs:23-33,188-225`; `crates/arxiph-wasm/src/viewer.rs:36-42,129-175` |
| **FUZZ-15** | `share_link_decoding` (`link_core::validate_theme`) | Oversized `theme.json`, non-NFC Unicode confusables, unknown fields (`evil_css`), `javascript:` URLs, low-contrast token overrides, control chars | Enforces `VIEWER_MAX_THEME_JSON_BYTES`, UTF-8 + Unicode NFC check, `#[serde(deny_unknown_fields)]`, strict 19-token allowlist, WCAG AA `>= 4.5:1` contrast, `https://`-only links, and error messages that never echo raw file contents. | **Info** | **Mitigated / Verified** | `privatebase@9ad18789:crates/link-core/src/viewer_theme.rs:117-165` |
| **FUZZ-16** | `share_link_decoding` (`arxiph_wasm::viewer::seal_request_submission_json`, `open_send_bundle_at_json`, `inspect_request_manifest_with_password_json`) | Multi-megabyte `manifest_bytes` / `answers_json` passed directly to WASM viewer entrypoints | **Fixed in Wave 7 (`W7-IMPORT-HARDENING`):** Added `MAX_MANIFEST_BYTES = 64 * 1024` (64 KiB) and `MAX_REQUEST_ANSWERS_JSON_BYTES = 128 * 1024` (128 KiB) in `crates/arxiph-wasm/src/viewer.rs` and enforced them prior to `postcard`/`serde_json`/`link-core` decoding across Send open, Request manifest inspection, and Request submission sealing, verified by `crates/arxiph-wasm/tests/viewer_limits.rs`. | **Low** | **Fixed (Wave 7)** | `crates/arxiph-wasm/src/viewer.rs`; `crates/arxiph-wasm/tests/viewer_limits.rs` |

---

## 16. Operational Verification & Fuzzing Commands

- **PR CI Compile Gate (Stable Rust):**
  ```bash
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target/fuzz-check \
    cargo check --manifest-path fuzz/Cargo.toml
  ```
- **Nightly / Pre-Release Smoke Fuzz (Nightly Rust + `cargo-fuzz`):**
  ```bash
  for target in import_parsers ipc_framing cbor_authdata share_link_decoding; do
    cargo +nightly fuzz run --fuzz-dir fuzz "$target" "fuzz/corpus/$target" -- -max_total_time=30 -rss_limit_mb=1024
  done
  ```
- **Supply-Chain & Static Hygiene Gates:** `cargo audit` (with `.cargo/audit.toml`), `cargo deny check all` (with `deny.toml`), `cargo clippy --workspace --all-targets -- -D warnings`, and `xtask` brand/token contrast checks.
