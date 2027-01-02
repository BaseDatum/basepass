<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Security Audit & Threat Model

- **Audit Scope:** Arxiph workspace at `main` (`6132bc0`, Wave 4 integrated baseline `9dd9a22`, Wave 5 frozen contract `docs/contracts/wave-5.md`)
- **Upstream Platform Pin:** `BaseDatum/privatebase` @ `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` (uniform across all 11 workspace crates)
- **GUI Engine Pin:** `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a` (isolated strictly to `arxiph-app` and `arxiph-theme`)
- **Task:** T33 (`W5-SEC-AUDIT`) + Wave 4 Seam Review §3.1–§3.4 extension hardening
- **Mode:** Static source & architecture audit (no-compile writer lane; Integrator runs `cargo audit`, workspace tests, and extension tests per `docs/contracts/wave-5.md §11`)

---

## 1. System Architecture & Zero-Server Trust Boundaries

Arxiph is a **100% client-side** local-first password, passkey, TOTP, SSH key, and sensitive-data manager built exclusively on **Private Base** client SDK crates (`privatebase`, `encrypted-sqlite`, `sealed-envelope`, `device-keys`, `agent-seat`, `link-core`, `evidence-verify`, `privatebase-native`, `privatebase-crdt-merge`, `sqlite-change-capture`, `privatebase-wasm`). Arxiph ships **zero** backend server crate, custom relay, hosted API, control-plane admin caller, or embedded secret key.

### 1.1 Embedded Configuration & Client Identifiers

Verified directly across `crates/arxiph-store/src/vault.rs:55-95` and `crates/arxiph-ffi/src/config.rs`:

- **Public Project ID:** `16b298ce987a15b1100107555f7a8ca2` (`DEFAULT_PRIVATEBASE_APP_ID`)
- **Only Embedded Key (Public, Client-Safe):** `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` (`DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`). Static workspace audit confirms zero `pb_sec_*` or control-plane secret keys exist anywhere in the repository.
- **Environment Variable Prefix:** Exclusively `ARXIPH_PRIVATEBASE_*` (`ARXIPH_PRIVATEBASE_APP_ID`, `ARXIPH_PRIVATEBASE_PUBLISHABLE_KEY`, `ARXIPH_PRIVATEBASE_REGION`, `ARXIPH_PRIVATEBASE_ENVIRONMENT`, `ARXIPH_PRIVATEBASE_AUTH_ISSUER`, `ARXIPH_PRIVATEBASE_JWKS_URL`, plus Wave 5 viewer branding variables `ARXIPH_PRIVATEBASE_VIEWER_KEY_ID` and `ARXIPH_PRIVATEBASE_VIEWER_HOST`).
- **Local-Only Daemons:**
  - `arxiph-app` local IPC server: Unix domain socket (`0600` in `0700` directory) or Windows named pipe (`D:P(A;;GA;;;<USER_SID>)`); never listens on TCP/UDP.
  - `arxiph-ssh`: local OpenSSH agent Unix socket / Windows `openssh-ssh-agent` named pipe.
  - `arxiph-mcp`: strictly local `stdio` or loopback-only (`127.0.0.1` / `::1`) Streamable HTTP (`allow_non_loopback` is unconditionally refused at `crates/arxiph-mcp/src/server.rs:138-143`).

### 1.2 Trust Boundary Map

```text
+-----------------------------------------------------------------------------------+
| LOCAL USER DEVICE (Trusted Execution Boundary)                                    |
|                                                                                   |
|  [arxiph-app (Rune GUI)]  <--- X-Wing + XChaCha20-Poly1305 IPC ---> [bp CLI]    |
|    |-- arxiph-store (PrivateBase VaultedDatabase, CRDT, Secret Columns)         |
|    |-- arxiph-crypto (XChaCha20-Poly1305, BLAKE3, X-Wing, ML-DSA-65+Ed25519)    |
|    |-- arxiph-ssh (OpenSSH Agent, per-use owner modal, RFC 8332 no-SHA-1)       |
|    +-- IpcApprovalBridge (60s fail-closed modal) <--- [arxiph-native-host]      |
|                                                         ^  (4B-len JSON stdio)    |
|  [arxiph-mcp (stdio / loopback HTTP + Host/Origin/Bearer)]                      |
|    |-- agent-seat read-only SQLite scope copy           |                         |
|    +-- IpcOwnerApprover / DenyAllApprover (fail-closed) |                         |
|                                                         v                         |
|  [Mobile Native Shells (iOS / Android)]          [MV3 Browser Extension]          |
|    |-- arxiph-ffi (UniFFI 0.31, zero rune/rmcp)  |-- Background SW (no storage) |
|    |-- Apple Keychain Group (Owner / Reader)       |-- Popup (concealed IPC copy) |
|    +-- Android KeyStore + FLAG_SECURE              +-- Content (Closed ShadowDOM, |
|                                                        zero secrets, passkey hook)|
+-----------------------------------------+-----------------------------------------+
                                          |
                 Encrypted Ciphertext Only (End-to-End Encrypted)
                                          v
+-----------------------------------------------------------------------------------+
| UNTRUSTED / HONEST-BUT-CURIOUS NETWORK & INFRASTRUCTURE                           |
|  - Private Base Relay / Virtual Device (sees only E2EE CRDT deltas, sealed blobs, |
|    and Send/Request ciphertexts; cannot read VaultKey, ItemKeys, or #1 fragments) |
|  - Private Base Branded Link Viewer host (serves stock viewer JS + signed theme;  |
|    see Section 4 truthful claim T1-T10 for web-delivered JS trust limits)         |
|  - Have I Been Pwned v3 Range API (opt-in only; 5-char SHA-1 prefix + Add-Padding |
|    over rustls X25519MLKEM768 PQ TLS; never receives plaintext or 35-char suffix)  |
+-----------------------------------------------------------------------------------+
```

### 1.3 Adversary Model

| Adversary | Capabilities | Primary Defenses |
| :--- | :--- | :--- |
| **A1. Passive / Active Network Attacker ("Harvest Now, Decrypt Later")** | Captures all sync, backup, Send/Request, and Watchtower traffic today for future CRQC decryption. | X-Wing (`X25519 + ML-KEM-768`) KEM everywhere Arxiph controls the protocol; ML-DSA-65 + Ed25519 composite signatures; 256-bit Grover-safe AEAD (`XChaCha20-Poly1305` / `AES-256-GCM-SIV`); PQ `X25519MLKEM768` TLS for HIBP. |
| **A2. Compromised Sync Infrastructure / Malicious Relay / Cloud Storage** | Reads, replays, transplants, or tampers with synced rows, sealed blobs, or backup files. | Per-item random 256-bit `ItemKey` with domain-separated AAD (`vault_id`, `item_id`, `key_ver`, `item_type`, `rev`, `attachment_id`); `SecretColumn` isolation; post-eviction `VaultItemKey` rotation; offline `.pbevidence` verification. |
| **A3. Other Local OS User (Multi-User Machine)** | Attempts to connect to local IPC sockets/pipes or read pairing credentials / vault files. | Unix `0700` dirs / `0600` sockets & files; `SO_PEERCRED` / `LOCAL_PEERCRED` / `LOCAL_PEERPID`; Windows `D:P(A;;GA;;;<USER_SID>)` pipe DACL + `OpenProcessToken` / `EqualSid` verification; process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `PT_DENY_ATTACH`). |
| **A4. Malicious / Compromised Web Page or Cross-Origin Iframe** | Runs arbitrary JS in the browser tab; injects hidden honeypot inputs, synthetic click events, or cross-origin iframes; tries to harvest passkeys or passwords. | Zero secrets in content scripts; Closed Shadow DOM (`mode: "closed"`); `ev.isTrusted` click gating; live `navigator.userActivation?.isActive` passkey relay; strict `rpId` vs `origin` PSL validation; honeypot/hidden-field rejection; cross-origin iframe `APPLY_FILL_FROM_POPUP` refusal. |
| **A5. Malicious / Prompt-Injected Local AI Agent** | Holds a valid MCP seat token; attempts to exfiltrate out-of-scope items, bulk-dump secrets, bypass owner approval, or conceal cloud-model exfiltration. | Private Base `agent-seat` read-only SQLite scope copy (zero secret columns synced to seat); single-field disclosure only; fail-closed `DenyAllApprover` / `IpcOwnerApprover` desktop approval modal with mandatory cloud-model warning; signed read receipts. |
| **A6. Border / Physical Device Inspection (Offline/Locked Device)** | Seizes unlocked or locked device, inspects disk/WAL/backups, or coerces unlock of travel-safe vaults. | `WholeDatabase` key-evicting lock (`E7201`) with `ReceiveAndPark` spooling; Travel Mode zero-tombstone local purge of non-safe vaults + companion files (`-wal`, `-shm`, `.blobs`, `.privatebase-*`); Android `FLAG_SECURE` + backup exclusions; Apple privacy shield on background. |

---

## 2. Cryptographic & Post-Quantum Threat Model

Arxiph enforces a strict **post-quantum wherever possible, never downgrade** mandate across all Arxiph-controlled protocols, wrapping audited libraries (`chacha20poly1305`, `blake3`, `x-wing`, `sealed-envelope`, `link-core`, `passkey-authenticator`, `argon2` via Private Base) with zero hand-rolled ciphers, KDFs, or encoders.

### 2.1 Vault & Item Key Hierarchy (`crates/arxiph-crypto/src/item.rs`)

- **Symmetric Cipher:** `XChaCha20-Poly1305` (256-bit key, random 192-bit CSPRNG nonce via `getrandom`, 128-bit Poly1305 tag — 128-bit post-quantum security under Grover's algorithm).
- **Domain-Separated BLAKE3 KDF (`blake3` with `zeroize`):**
  - `VaultItemKey = BLAKE3::derive_key("Arxiph 2026 vault item key v1", vault_key || vault_id)` (`item.rs:72,430-436`)
  - `ItemPayloadKey = BLAKE3::derive_key("Arxiph 2026 item payload key v1", item_key)` (`item.rs:75,638`)
  - `AttachmentKey = BLAKE3::derive_key("Arxiph 2026 attachment key v1", item_key || attachment_id)` (`item.rs:79,670-676`)
  - `AttachmentPayloadKey = BLAKE3::derive_key("Arxiph 2026 attachment payload key v1", attachment_key)` (`item.rs:83,688`)
  - Recipient HPKE X-Wing wrap AAD domain prefix: `b"Arxiph 2026 recipient wrap v1"` (`recipient.rs:40`)
- **Fixed-Width Big-Endian AAD Layouts (Transplant Prevention):**
  - **Item Key Wrap (37 B, `item.rs:441-452`):** `0x01 || vault_id (16 B) || item_id (16 B) || key_ver (u32 BE, 4 B)` — prevents moving a wrapped item key across vaults, items, or key rotation versions.
  - **Item Payload (42 B, `item.rs:457-470`):** `0x02 || vault_id (16 B) || item_id (16 B) || item_type (u8, 1 B) || rev (u64 BE, 8 B)` — prevents cross-vault, cross-item, type-confusion, and revision rollback transplants.
  - **Attachment Payload (49 B, `item.rs:475-486`):** `0x03 || vault_id (16 B) || item_id (16 B) || attachment_id (16 B)` — binds sealed blob ciphertexts to their exact owning item and attachment ID.
- **Secret Hygiene:** `VaultKey`, `VaultItemKey`, `ItemKey`, `SecretString`, `SecretBytes`, and `SecretBox` implement `ZeroizeOnDrop`, constant-time equality (`subtle::ConstantTimeEq`), and redacted `Debug`/`Display` (`REDACTED`).

### 2.2 Database Lock, Key Eviction & Multi-Method Unlock

- **Key-Evicting Lock (`crates/arxiph-store/src/vault.rs:241-244, 417-426`):** Opens every vault with `LockScope::WholeDatabase` and `LockedSyncMode::receive_and_park_default()`. Calling `lock()` evicts all SQLite and sync keys from RAM inside Private Base, invalidates live `SecretHandle`s with `E7201`, parks incoming sync deltas encrypted on disk (`ReceiveAndPark`), and immediately wipes the in-memory `InMemorySearchIndex`.
- **Argon2id Profiles (`crates/arxiph-store/src/vault.rs:199-205`, `crates/arxiph-ffi/src/vault.rs:167-181`):** `64 MiB` (`Standard`) on desktop; `19 MiB, t=4, p=1` (`MobileLowMemory`) on iOS/Android to stay within AutoFill extension RSS ceilings (`< 25–30 MiB`).
- **M22 Passkey PRF Unlock Gate (`crates/arxiph-platform/src/unlock/controller.rs:87-220`):**
  - Enforces **sole-factor refusal (`E2007`)** on both enrollment (`enroll_passkey_prf:92-98`, refusing if no non-passkey gate exists) and removal (`remove_key_gate:123-138`, refusing removal of the last non-passkey gate while any `PasskeyPrf` gate remains).
  - Enforces **double-ceremony reproducibility (`E2006`)** during enrollment (via Private Base) and live 90-day periodic self-tests (`run_passkey_self_test:177-220`, executing two independent PRF evaluations over a fresh 32-byte CSPRNG `salt_nonce` and verifying constant-time non-zero equality).

### 2.3 Post-Quantum Asymmetric Primitives (Level-Polymorphic CNSA 2.0 & Standard)

- **Level-Polymorphic Recipient Wrapping (`crates/arxiph-crypto/src/recipient.rs`):** Dispatches strictly on the vault's active `SecurityLevel`:
  - **`CNSA 2.0` (default):** Pure FIPS 203 `HPKE ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM` (`alg_id = 0x02`), refusing classical/hybrid `0x01` keys.
  - **`Standard`:** Hybrid `HPKE X-Wing (X25519 + ML-KEM-768)` (`XWingRejectNonContrib` + `HkdfSha256` + `ChaCha20Poly1305`, RFC 9180 Base mode, `draft-connolly-cfrg-xwing-kem-09`, `alg_id = 0x01`).
  - Used for:
    - Local desktop IPC pairing and per-connection forward-secret sessions (`arxiph-ipc`, `KEM_ALG_XWING_V1 = 0x01`).
    - Shared Vault post-eviction `VaultItemKey` rotation envelopes (`crates/arxiph-store/src/shared/rotation/`, `SHARED_VAULT_WRAP_ALG_MLKEM1024_V2 = 0x02` on CNSA 2.0, `0x01` on Standard; persists envelopes into `vault_key_handoffs` and commits fresh `ItemKey`s, re-encrypted item bodies, fresh independent attachment keys/blobs, and `vault_meta` inside one atomic SQLite transaction).
    - Emergency Access guardian envelopes (`crates/arxiph-store/src/emergency/crypto/`, `EMERGENCY_WRAP_ALG_MLKEM1024_V2 = 0x02` on CNSA 2.0, `0x01` on Standard; AAD binds `security_level`, `grant_id`, `vault_id`, `guardian_id`, `access_level`, `wait_period_secs`, `issued_at_ms`).
    - Security-level upgrade handoffs (`crates/arxiph-store/src/security_level.rs`, atomic SQLite transaction over `vault_items`, `item_attachments`, `vault_meta`, and `vault_key_handoffs`; one-way `Standard -> CNSA 2.0`, refusing downgrades).
    - Request link responder submissions (`CollectManifestV1.request_key` via `link_core::seal_collect_submission`).
- **Level-Polymorphic Post-Quantum Signatures (`crates/arxiph-crypto/src/signature.rs`):** Pure FIPS 204 `ML-DSA-87` (`alg_id = 0x12`) on `CNSA 2.0` vaults and RFC 10073 strict AND-gate `ML-DSA-65 + Ed25519` (`alg_id = 0x01`) on `Standard` vaults (`alg_id` prepended into domain context `<= 254` B). Used for:
  - Shared Vault key-rotation attestations (`KEY_ROTATION_RECEIPT_DOMAIN = "Arxiph 2026 shared-vault key-rotation v2"`, verified against pinned issuer key and minimum security level).
  - Offline `.pbevidence` compliance pack seals (`evidence_verify::verify_pack_jsonl`, `crates/arxiph-store/src/shared/evidence.rs`).
  - Emergency Access envelopes and signed lifecycle transitions (`EMERGENCY_SIG_CONTEXT = "Arxiph 2026 emergency-access v2"`, verified *before* HPKE decapsulation against pinned grantor key and minimum security level).
  - Travel Mode metadata-only audit manifests (`TRAVEL_AUDIT_SIG_CONTEXT`, `travel/purge.rs:136-203`).
  - Branded Link Viewer theme releases (`VIEWER_RELEASE_SIG_CONTEXT` via `link_core::{sign_viewer_release, verify_viewer_release}`).
- **Post-Quantum Website Passkeys (`crates/arxiph-core/Cargo.toml:18-20`, `crates/arxiph-core/src/passkey/authenticator.rs:212-222`):** Default feature `pq-passkeys` is ON; prefers FIPS 204 `ML-DSA-65` (COSE `-49`) and `ML-DSA-44` (COSE `-48`) whenever advertised by the Relying Party in `pubKeyCredParams` (sorted ahead of classical algorithms in `ipc_server.rs:1417-1422` as well).
- **Travel Mode Zero-Tombstone Purge (`crates/arxiph-store/src/travel/purge.rs:391-542, 650-703`):** Closes non-travel-safe vault handles and removes the SQLite file plus `-wal`, `-shm`, `-journal`, `.blobs`, `.privatebase-parked`, and all `.privatebase-*` sidecars strictly at the filesystem layer without issuing SQL `DELETE` statements (so zero CRDT delete tombstones propagate to synced devices). Refuses to purge the last safe vault unless explicitly opted in.
- **Watchtower HIBP Privacy (`crates/arxiph-watchtower/src/hibp/mod.rs`):** Opt-in only (zero network traffic during offline audits). Sends only the 5-character uppercase hex SHA-1 prefix (`GET /range/{PREFIX5}`) with `Add-Padding: true`, discards `:0` dummy entries, compares the 35-character suffix in constant time (`subtle::ConstantTimeEq`), rejects non-loopback `http://` URLs, disables HTTP redirects, and uses `rustls` with `aws_lc_rs` + `prefer-post-quantum` prioritizing `X25519MLKEM768` (`Cargo.toml:40`, verified by `pq_tls_key_exchange_preferred()`).

### 2.4 Classical Exception Register (Approved External-Standard Constraints & Pending Private Base Paths)

*Updated for post-quantum hardening (`BaseDatum/privatebase@a823511f`, CNSA 2.0 default for new vaults, strict hybrid-only TLS 1.3 in `arxiph-proxy` and `arxiph-watchtower`, `LocalCa` ECDSA P-384, and `SshKeygenAlgorithm::EcdsaP384`). See [`docs/crypto-inventory.md`](../crypto-inventory.md) and [`docs/threat-model.md §12`](../threat-model.md#12-post-quantum-vs-classical-cryptography-register) for the full 29-item inventory.*

Every classical primitive remaining in Arxiph is mandated by an external protocol, OS hardware keystore, third-party file format, or an explicitly tracked Private Base upstream transport/ratchet item, and never weakens Arxiph-controlled vault or sync security:

| Subsystem | Classical Primitive(s) | Reason / External Spec | Confinement & Mitigation |
| :--- | :--- | :--- | :--- |
| **Website & OS Passkeys** (`arxiph-core`, `arxiph-app`, `arxiph-ffi`, `arxiph-win-plugin`) | `ES256 (-7)`, `EdDSA (-8)`, `Ed25519 (-19)`, `ES384 (-35)`, `ES512 (-36)`, `RS256 (-257)` | External RPs & OS brokers rarely advertise ML-DSA yet. | `pq-passkeys` ON by default; `PasskeyAuthenticator::make_credential` prioritizes `ML-DSA-65 (-49)` -> `ML-DSA-87 (-50)` -> `ML-DSA-44 (-48)` ahead of classical options regardless of RP order; classical keys flagged `"Classical"` in Quantum exposure and stored inside PQ-encrypted vault. |
| **OpenSSH Agent & Git `SSHSIG`** (`arxiph-ssh`) | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256`, `rsa-sha2-512` (min 2048-bit) | OpenSSH `PROTOCOL.agent`, `PROTOCOL.sshsig`, RFC 8332, Git `gpg.format = ssh`. `Ed25519` and `P-256` are on the USG 2026-12-30 accelerated migration list. | Legacy SHA-1 `ssh-rsa` and deprecated DSA strictly rejected; `EcdsaP384` keygen added; all classical SSH keys flagged `"Classical"` in Quantum exposure with `Rotate` action where applicable; private keys decrypted transiently and zeroized on drop. |
| **FIDO2 / CTAP2 Hardware Keys** (`arxiph-platform`) | `ECDSA P-256` (`ES256`) | Current FIDO2/CTAP2 hardware security keys. | Flagged `"Classical"` in Quantum exposure; sole-factor refusal (`E2007`) and double-ceremony PRF verification enforced. |
| **Local Proxy CA** (`arxiph-proxy`) | `ECDSA P-384` (`PKCS_ECDSA_P384_SHA384`) loopback X.509 certs | Local HTTP/mTLS clients require X.509 certificate chain verification. | Upgraded from P-256 to P-384; strictly loopback-only, paired with strict hybrid/PQ-only TLS 1.3 key exchange (classical-only peers refused). |
| **HIBP Range API** (`arxiph-watchtower::hibp`) | `SHA-1` (first 5 hex chars only) | HIBP Pwned Passwords v3 Range API specification. | `sha1` crate confined strictly to `arxiph-watchtower::hibp`; opt-in only; `Add-Padding: true`; TLS 1.3 prefers ML-KEM (strict refusal in CNSA 2.0 / `require_pq`; classical fallback in Standard mode is flagged in Quantum exposure); 35-char suffix never leaves device. |
| **Third-Party Import / Export** (`arxiph-import`) | Bitwarden EncString v2, KeePass KDBX 4.1, 1PUX, Proton Pass, Dashlane, FIDO CXF JSON | External vault interchange formats. | Decrypted solely in zeroizing RAM buffers; immediately re-encrypted into Arxiph PQ vault; raw import bytes scrubbed on commit/cancel/lock. |
| **OS Hardware Keystores & Biometrics** (`arxiph-platform`, Apple, Android, Windows) | Apple Secure Enclave / Keychain, Android `AndroidKeyStore` AES-256-GCM + `BiometricPrompt`, Windows Hello / CNG TPM KSP / DPAPI, Linux Secret Service | OS hardware-backed wrapping APIs. | Defense-in-depth wrapper around Arxiph's 256-bit local keys; vault data and sync remain protected by 256-bit AEAD + PQ primitives independently. |
| **Private Base Share Message Ratchet** (`sealed-envelope@a823511f`) | Per-frame `Ed25519` (`MESSAGE_FRAME_SIG_LEN = 64`) | Named exception by owner ruling; chain certificates use hybrid `ML-DSA-65 + Ed25519`. | Surfaced in Quantum exposure as a named exception; dynamically probed from `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN`. |
| **Private Base Relay & Virtual Device Transport** (`privatebase@a823511f`) | TLS 1.3 `default_provider()` (prefers `X25519MLKEM768` with classical fallback) + `Ed25519` `HelloV4` / VD proofs | Pending upstream Private Base relay wire v6 / strict hybrid-only handshake. | Surfaced as `"classical (pending Private Base)"` in Quantum exposure; warns rather than faking PQ-only. |
| **Private Base Peer-to-Peer (`iroh`) Transport** (`privatebase@a823511f`) | QUIC TLS 1.3 (no strict hybrid-only refusal toggle) + `Ed25519` `PeerId` | Pending upstream strict hybrid-only iroh transport policy. | Surfaced as `"classical (pending Private Base)"` in Quantum exposure. |

*Note: TOTP / HOTP (`HMAC-SHA1/256/512`) and AWS SigV4 / SCRAM-SHA-256 are symmetric MAC/KDF primitives with no classical public-key exposure and are intentionally excluded from Quantum exposure warnings. Branded Link Viewer file digests (`SHA-256`) are signed under `ML-DSA-65 + Ed25519` (`SignedViewerReleaseV1`).*

---

## 3. Inter-Process & Browser Extension Boundaries

### 3.1 Desktop Local IPC (`arxiph-ipc`, `arxiph-platform`, `arxiph-app`)

- **Transport Hardening (`crates/arxiph-platform/src/ipc/security.rs`):**
  - Unix: parent directory verified real (non-symlink), owned by `geteuid()`, tightened to `0o700`; socket path rejects pre-existing symlinks and is tightened to `0o600`.
  - Windows: named pipe created with protected DACL `D:P(A;;GA;;;<USER_SID>)` (`security.rs:74-86`) denying all other local users, services, and network logons at kernel level.
- **OS Peer Authentication (`crates/arxiph-platform/src/ipc/peer.rs`):** Before reading wire byte 0, every stream verifies peer identity against `PeerPolicy::SameCurrentUser`:
  - Linux: `SO_PEERCRED` (`euid`, `egid`, `pid`).
  - macOS: `LOCAL_PEERCRED` (`euid`, `egid`) + `LOCAL_PEERPID` (`pid`) via safe `nix` `getsockopt` (zero `unsafe`).
  - Windows: `GetNamedPipeClientProcessId` -> `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` -> `OpenProcessToken(TOKEN_QUERY)` -> `GetTokenInformation(TokenUser)` -> `EqualSid` against current process token.
- **Persistent Identity & Pairing (`server_store.rs`, `credentials.rs`):**
  - Desktop server stores its X-Wing seed and paired client records in `desktop-ipc-store.enc` sealed with `XChaCha20-Poly1305` (AAD `Arxiph 2026 desktop-ipc-store v1`) under an OS-keystore device-bound secret (`Keystore::get_or_create_device_bound_secret`; degrades on headless Linux without Secret Service to a `0o600` local key file inside the `0o700` config dir).
  - Client pairing files (`cli-ipc-pairing.json`, `native-host-pairing.json`, `mcp-ipc-pairing.json`, `ssh-agent-ipc-pairing.json`) use atomic `O_CREAT | O_EXCL` temp writes (`PairedCredentialFile`). *(See **SEC-03** in Section 7 for Windows `icacls.exe` principal/PATH hardening and Unix UID/TOCTOU improvements.)*
- **Session Crypto & Approval Gating (`ipc_server.rs`):**
  - Per-connection ephemeral X-Wing handshake + `XChaCha20-Poly1305` encrypted RPC frames with strict monotonic sequence numbers and 1 MiB frame ceiling.
  - Pairing requires desktop verification of a 6-digit SAS code.
  - One approval bridge (`IpcApprovalBridge`, red-team round 2): every prompt is bound to a unique non-nil `request_id` and its authenticated requester, queued FIFO behind the prompt on screen (never replacing it), and answered with an `IpcApprovalDecision { approved, user_verified }`; deny, timeout, lock, and client revocation all deliver the fail-closed `DENIED` decision.
  - WebAuthn `PasskeyCreate` / `PasskeyGet` assert `UV = 1` only when `user_verified` is true, which only the "Verify & Approve" action produces: the worker checks the typed master password with Argon2id against the account password envelope (`ArxiphVault::verify_account_password`) before calling `resolve_verified`. A plain "Approve" is User Presence only (`UV = 0`); requests that require UV or PRF are then refused. A wrong or unavailable password denies the request.
  - Secret-bearing RPCs (`ItemGet { include_secrets: true }`, `TotpCode`, `ApproveAgentDisclosure`, `ClipboardCopy`, `PasskeyCreate`, `PasskeyGet`, `SshSign`) gate behind a 60-second fail-closed `IpcApprovalPrompt` modal. *(See **SEC-01** and **SEC-02** in Section 7 — critical post-approval lock re-check gap discovered in `ItemGet` and `TotpCode`!)*

### 3.2 Local OpenSSH Agent (`crates/arxiph-ssh`)

- **Fail-Closed Design (`agent.rs`, `keys.rs`):**
  - Vault locked -> `request_identities()` returns empty list; `sign()` returns `AgentError::Failure`.
  - Mutation requests (`add_identity`, `remove_identity`, `remove_all_identities`, `lock`, `unlock`, `extension`) are unconditionally refused — SSH keys live exclusively in the encrypted vault.
  - Private keys are **never cached** across requests; `sign()` resolves public metadata, drops the vault handle before awaiting per-use `SshApprovalGate` (presenting key title, SHA-256 fingerprint, peer PID, SHA-256 payload digest, and classified purpose: Git `SSHSIG`, generic `SSHSIG`, SSH userauth, or Unknown), then re-checks `unlocked_vault()`, re-fetches and verifies public key equality, signs transiently, and drops/zeroizes the decrypted key (`agent.rs:197-263`).
  - **RFC 8332 No-SHA-1 Enforcement (`keys.rs:309-389`):** Direct `rsa 0.9` CRT signing enforces `>= 2048`-bit modulus, honors `RSA_SHA2_512`/`RSA_SHA2_256` flags, defaults `flags == 0` to `rsa-sha2-512`, and **never** emits legacy SHA-1 `ssh-rsa`.

### 3.3 Local AI Agent Seats & MCP Server (`arxiph-agent`, `arxiph-mcp`)

- **Strict Isolation & Fail-Closed Defaults:**
  - `rmcp` (`=3.17.0`) is isolated behind an off-by-default `mcp` feature on `arxiph-agent`, enabled exclusively by `arxiph-mcp` (0 edges in `arxiph-app`, `arxiph-ffi`, `arxiph-wasm`, `arxiph-cli`).
  - Agent seats read only a dedicated Private Base `agent-seat` read-only SQLite scope copy containing zero secret columns (`vault_items.wrapped_item_key` and `payload_ciphertext` are excluded from the seat projection).
  - `ArxiphMcpHandlerBuilder::new` defaults to `DenyAllApprover` + `DenyAllSecretResolver` (`handler.rs:115-124`) with **no auto-approve flag**.
  - Production desktop mode (`IpcOwnerApprover`) enforces scope verification (`VAULT_ITEMS_TABLE` membership + non-trashed check) *before* prompting the owner over X-Wing IPC (`IpcRequest::ApproveAgentDisclosure`), renders a mandatory cloud-model disclosure warning whenever `model_disclosure` is remote/unknown or placement is hosted (`SeatDisclosureMetadata::default()` defaults to `AgentModelDisclosure::Unknown` — fail-safe!), extracts a single approved field, and records a tamper-evident Private Base signed read receipt before releasing bytes (`handler.rs:549-760`).
  - Streamable HTTP transport (`server.rs:95-174`) unconditionally rejects `allow_non_loopback == true` and non-loopback `bind_addr`, enforces `Host` and `Origin` allowlists (`enforce_origin_validation()`), and requires constant-time BLAKE3 `pbseat_...` bearer authentication via `agent_seat::mcp::mcp_http_auth_middleware`. *(See **SEC-05** in Section 7 for the concurrent `stashed_secret` slot hazard in `IpcOwnerApprover`.)*

- **Outbound Agent Proxy Credentials (`crates/arxiph-app/src/desktop/proxy_credentials.rs`, red-team round 2):** every connected AI tool gets one keystore-minted 256-bit per-seat proxy token (`arxpx_` + 43 base64url chars, slot `com.arxiph.proxy.credentials.seat.v1.<BLAKE3 slot tag>`, honouring `ARXIPH_KEYSTORE`). Connect writes it into the tool's `http://seat:<token>@127.0.0.1:<port>` proxy URL through atomic `0600` symlink-safe writes, refuses static or malformed tokens (no `arxiph-local` / `local-mcp-token` fallbacks), and deletes the token on Disconnect. The local proxy CA is opened with the same resolved keystore (never a silent in-memory one), although `arxiph-proxy` `ca.rs` still regenerates its P-384 CA key on each start. The proxy and the Redis/Postgres/mTLS endpoints authenticate clients only against `PolicyEngine` seat grants (constant-time token compare); the desktop app does not yet register seat grants, so these endpoints currently refuse every client (fail closed).

### 3.4 MV3 Browser Extension (`extension/`)

- **Zero-Secret Content Script Architecture:**
  - Verified by `extension/tests/content_security.test.ts` and `extension/tests/security_hardening.test.ts`: `extension/src/content/**` contains zero references to `WasmIpcClient`, `arxiph-wasm`, `ItemPayload`, `localStorage`, `sessionStorage`, `chrome.storage`, or `browser.storage`.
  - Inline autofill menu (`overlay.ts`) mounts inside a **Closed Shadow DOM** (`attachShadow({ mode: "closed" })`), renders only non-secret `MatchCandidate` metadata, and requires `ev.isTrusted` clicks plus an explicit opt-in checkbox on unencrypted `http://`.
  - Honeypot/hidden/zero-size/zero-opacity/aria-hidden/disabled/readOnly inputs are rejected (`detector.ts`).
  - Native host (`arxiph-native-host`) terminates X-Wing IPC; long-term `PairingKey` bytes never enter the browser extension. `storage.local` stores only the non-secret `arxiph_paired_label`.
- **Hardening Applied in Wave 5 (`W4-SEAM-REVIEW §3.1–§3.4` + Cross-Origin Broadcast Guard):**
  1. **Live Passkey User Activation (`extension/src/content/index.ts`):** Replaced hardcoded `userGesture: true` on `PASSKEY_CREATE_REQUEST` and `PASSKEY_GET_REQUEST` with `hasActiveUserGesture()` reading `navigator.userActivation?.isActive ?? false` (fail-closed when absent or inactive).
  2. **Cross-Origin Iframe `APPLY_FILL_FROM_POPUP` Refusal (`extension/src/content/index.ts`):** Because `content.js` injects into `all_frames: true`, `tabs.sendMessage(tabId, payload)` reaches all frames. Added `evaluatePopupFillFrameSecurity(...)` rejecting `sec.isCrossOriginFrame` so popup/shortcut fills can never push top-frame credentials into embedded third-party iframes.
  3. **Passkey PRF Forwarding & CBOR `getAuthenticatorData()` (`extension/src/content/passkey_hook.ts`):** Extracts `pk.extensions?.prf?.eval.{first,second}` into base64url no-pad bridge fields on create/get, and decodes `"authData"` from CBOR `attestationObject` (depth-bounded, non-throwing pure-TS CBOR map lookup) instead of returning `new ArrayBuffer(0)`.
  4. **Safe `arxiph-fill-active` Command (`extension/src/background/{index,service}.ts`):** Enforces strict `https://` or loopback URL check, opens popup when unpaired/locked/0 matches/>1 ambiguous matches, and pushes a single-use fill with `allowInsecureHttp: false` only for a unique secure match.
  5. **Concealed Desktop Clipboard for Generated Secrets (`extension/src/{shared/messages,background/service,popup/index}.ts`):** Routes popup generated-secret Copy through `POPUP_COPY_GENERATED` -> `clipboard_copy` (`concealed: true`, `clear_after_secs: 30`), refuses to bypass explicit desktop user denial (`user_denied`), and falls back to `navigator.clipboard.writeText` only when desktop IPC is unavailable with an honest non-concealed banner.

---

## 4. Web Portal & Branded Link Viewer Trust Model

Arxiph Sends (`LinkMode::View`, frozen snapshot `live: false`) and Requests (`LinkMode::Collect`) rely on Private Base's **Branded Link Viewer** (`privatebase@f51b6f8f:docs/contracts/branded-link-viewer.md`).

### 4.1 Truthful Security Claim (Verbatim Alignment with Private Base §3)

> "Your link page shows only a theme you signed. Private Base cannot change your theme for recipients while it serves the published viewer code, and any change to that code or to your theme that is shown to the public is detectable with `pb viewer verify`. A host that serves altered code to one specific recipient can read that recipient's link, as with any web page; recipients who need more should open links in your app."

### 4.2 Threat Matrix (Private Base `branded-link-viewer.md §3` T1–T10)

| ID | Adversary / Scenario | Security Outcome & Mitigation |
| :--- | :--- | :--- |
| **T1** | Network attacker | Standard HTTPS/TLS; `#1` link fragment is never transmitted in HTTP requests. |
| **T2** | Stolen Private Base console session / API key (without developer signing key) | Cannot forge a valid `SignedViewerReleaseV1` (ML-DSA-65 + Ed25519 signing key stays strictly offline on developer machine) -> rejected (`E7826`). Withdrawing releases or retiring keys visibly degrades the page to stock style + `E7828` notice (never silent). |
| **T3** | Tampered platform database or object storage (honest served viewer JS) | Stock WASM viewer verifies `SignedViewerReleaseV1` against the 32-byte `key_id` and 16-byte `app_id` pinned in `/s/b/<app_id>/<key_id>/` and checks every file's SHA-256 -> rejects tampering, falls back to stock look + `E7828`. |
| **T4** | Host (insider, compromise, compulsion) alters viewer JS globally | Not preventable inside a first-visit browser, because the host serves `index.html` and JS. **Detectable externally:** stock bytes are reproducibly built (`BUILD-INFO.txt`) and `pb viewer verify <url>` checks served assets, signed release, and transparency log inclusion/consistency from independent networks. |
| **T5** | Targeted viewer JS substitution against a single recipient (IP/time/link) | **Not detectable by that recipient's browser** (inherent limitation of every web-delivered crypto page; SRI only pins subresources against host-served HTML, and Service Worker TOFU pinning is bypassable via host-updated `sw.js`). Strongest mitigation: native app opening of `/s/b/*` via universal/app links (tracked as Upstream Ask #3). |
| **T6** | Host serves an older, validly signed theme release (rollback) | Possible in v1; low impact (older palette/copy only; no code execution). Withdrawals are logged for monitors. |
| **T7** | Split-view transparency log equivocation | `pb viewer verify` persists the last Signed Tree Head per app and requires RFC 6962-style consistency proofs; isolated recipients without monitors cannot detect equivocation. |
| **T8** | Brand impersonation by a third-party app | Signing proves control of `key_id`, not legal identity. Mitigated by paid-plan gating (`E7827`), platform abuse takedown, and mandatory stock attribution/report footer (Invariant I4). |
| **T9** | Malicious theme attempting CSS exfiltration, hidden fields, or spoofed security copy | Prevented by Invariants I1 + I4 + `link_core::validate_theme`: data-only JSON (zero JS/HTML/CSS text/SVG/web fonts), 19 typed CSS variables, WCAG AA `>= 4.5:1` contrast enforced, length caps, no control chars, `textContent`-only insertion, PNG/WebP logos via `blob:` URLs, non-themeable security text. |
| **T10** | Developer viewer signing key loss or compromise | Loss: register a new key and ship updated `BrandedViewerPin`; old links retain their last release. Compromise: attacker still needs upload rights (T2) or host cooperation; retiring the key immediately causes old-pin links to display the `E7828` notice. |

### 4.3 Link Secret & Request Key Invariants

- **Fragment Scrubbing:** Both Private Base's stock viewer and Arxiph's static offline/self-hosted portals (`web/send/`, `web/request/`) scrub `window.location.hash` immediately after parsing `#1...` via `history.replaceState`, emit `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex, nofollow`, strict CSP (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'none'; form-action 'none'; base-uri 'none'`), and zero `innerHTML`/`localStorage`/`sessionStorage`.
- **One-Way Request Links (`crates/arxiph-store/src/requests/mod.rs`):** `CollectManifestV1` embeds only the ephemeral **X-Wing public key `pk_req`**; the decapsulation key `sk_req` never leaves the requester's encrypted Private Base vault and never appears in the Request URL. Submissions (v1 cap: 32,764 B) are sealed to `pk_req` so neither the Virtual Device nor an observer who obtains the Request URL can decrypt submitted answers.
- **Ephemeral Send Payloads (`crates/arxiph-store/src/sends/mod.rs`):** Only explicitly selected fields are copied into `send_payloads` (which is intentionally not a Secret Column so `share_link` exports the snapshot row), and `send_payloads` rows are hard-deleted immediately on creation failure, revocation, or `cleanup_expired()`.

---

## 5. Five-Platform OS Surface & Honest Capability Disclosures

| Platform | Hardware Keystore / Biometrics | Capture / Leak Protection | AutoFill / Passkey / IPC Boundary | Honest Disclosures & Residual Limits |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | Keychain Services + Touch ID (`SecAccessControl`, `.biometryCurrentSet`), Data Protection Keychain Access Group `$(AppIdentifierPrefix)com.basedatum.arxiph.shared`. | `exclude_from_capture(true)` supported (`NSWindowSharingNone`); `setrlimit(RLIMIT_CORE, 0)` + `ptrace(PT_DENY_ATTACH)` in release builds (`hardening/mod.rs:114-125`). | Unix `0600`/`0700` IPC + `LOCAL_PEERCRED`/`LOCAL_PEERPID`; `ASCredentialProviderViewController` (`Reader` role); Safari Web Extension App Group `group.com.basedatum.arxiph.vault`. | `PT_DENY_ATTACH` is intentionally skipped in debug builds (`hardening/mod.rs:127-132`); `arx`, `arxiph-mcp`, and `arxiph-native-host` do not yet call `harden_current_process()` (**SEC-04**). |
| **Linux** | D-Bus Secret Service (`org.freedesktop.secrets`, DH + AES-CBC session); headless fallback file (`desktop-ipc-wrap.key`, `0600` in `0700` dir) when Secret Service is absent. | `setrlimit(RLIMIT_CORE, 0)` + `prctl(PR_SET_DUMPABLE, 0)` (`hardening/mod.rs:93-112`). **Screen-capture exclusion is NOT supported** on X11/Wayland compositors; UI honestly surfaces `"Not Supported (Linux)"` badge + warning callout (`desktop/security.rs:282-289`). | Unix `0600`/`0700` IPC + `SO_PEERCRED`; FIDO2 HID opt-in (`--features fido2`, `libudev`) so headless CI builds cleanly. | On Wayland/X11, screen-sharing or screenshot tools with compositor permission can capture revealed secrets; users must rely on conceal-by-default and short reveal windows. Headless Linux IPC store wrap key relies on OS filesystem DAC (`0600`/`0700`) rather than hardware keystore. |
| **Windows 11** | Windows Hello / CNG TPM KSP / DPAPI; `SetErrorMode` suppresses crash UI dialogs (`hardening/mod.rs:134-149`). | `exclude_from_capture(true)` supported (`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`). | Named pipe with `D:P(A;;GA;;;<USER_SID>)` + `OpenProcessToken`/`EqualSid`; Wave 5 `arxiph-win-plugin` MSIX COM server (`IPluginAuthenticator` CLSID `6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`) dynamically loads `webauthn.dll` (Windows 11 24H2+), validates Windows operation request signatures, and delegates all signing over X-Wing IPC to `arxiph-app` (never touching SQLite directly). | `SetErrorMode` suppresses crash dialogs but does not block WerFault minidumps or `SeDebugPrivilege` debuggers. `PairedCredentialFile` Windows ACL hardening currently relies on `USERDOMAIN`/`USERNAME` env vars and `PATH`-resolved `icacls.exe` (**SEC-03**). Windows runtime paths are `#[cfg(windows)]`-gated and require native Windows 11 24H2+ CI validation. |
| **iOS** | Secure Enclave / Data Protection Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.biometryCurrentSet`); synchronizable iCloud Keychain for restore-only platform recovery key. | SwiftUI `scenePhase`/`willResignActive` privacy shield obscures UI and locks vault on backgrounding; `LockConfig.lock_on_background = true` & `lock_on_screen_lock = true` (`arxiph-ffi/src/vault.rs:127-128`). | `ArxiphApp` (`FfiKeychainSharingRole::Owner`) + `ArxiphCredentialProvider` (`Reader`, zero `rune`, zero `rmcp`, `< 25–30 MiB` RSS budget, `19 MiB` Argon2id, `network_enabled = false` on extension open). Rejects unexpanded `$(...)` Keychain access groups (`keychain.rs:95`). | `FfiCredentialSecret` crosses UniFFI as Swift `String` values (which cannot be securely zeroized in Swift ARC heap); Swift callers must avoid caching or logging revealed values (`os.Logger` omits secrets). |
| **Android** | `AndroidKeyStore` 256-bit `AES/GCM/NoPadding` with `setInvalidatedByBiometricEnrollment(true)` + `BiometricPrompt.CryptoObject`; Play Services Block Store (degrades cleanly on de-Googled devices). | `WindowManager.LayoutParams.FLAG_SECURE` on `MainActivity` and `CredentialProviderActivity`; `android:allowBackup="false"`, `data_extraction_rules.xml` & `full_backup_content.xml` excluding vault DB, `-wal`, `-shm`, `.privatebase-*`. | JNI keystore init (`Java_com_basedatum_arxiph_ffi_AndroidKeystoreInit_nativeInit`); `ArxiphAutofillService` (API 26+) enforcing explicit `TRUSTED_BROWSER_PACKAGES` allowlist before trusting `AssistStructure.webDomain`; `ArxiphCredentialProviderService` (API 34+) for passwords & passkeys. | Kotlin/JVM `String` values crossing UniFFI cannot be deterministically zeroized before GC; zero `Log.*` of secrets is mandatory. Native `cargo-ndk` cross-build and API 26/34 instrumented tests require Android NDK CI runner (absent on Machine 333). |
| **Rune Desktop UI Layer** | Delegates all crypto/storage to off-UI Tokio worker; `ZeroizingVaultState` drops & zeroizes decrypted UI view models on lock (`state.rs`). | All 6 password inputs (`lock/password`, `detail/edit-password`, `responsive.rs:1194`, `import_export.rs:285,733`, `sends.rs:588`) use `TextInput::new(...).secure()` (redacting accessibility tree & IME composition); secret wells render fixed-length `CONCEALED_MASK` (never leaking secret length) until explicit reveal; clipboard copies use `Tx::copy_secret` with 1 Hz countdown toast and automatic clear. | Approval modals mounted before responsive shell fallback (`workspace.rs`) so Compact/Medium viewports never hide security prompts. | Recovery Kit 24-word paste `TextArea` and 3-word confirmation `TextInput`s (`lock_screen.rs:345`) are not `.secure()` (intentional for typo verification during recovery, but visible on screen if not shielded). |

---

## 6. Supply-Chain & Static Hygiene Audit

### 6.1 Crate Memory-Safety (`unsafe_code`) Inventory (All 18 Workspace Crates)

Verified directly across every crate root in `crates/*`:

| Crate | Root Attribute | Handwritten `unsafe` Scope | Status |
| :--- | :--- | :--- | :--- |
| `arxiph-core` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:14`) |
| `arxiph-crypto` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:36`) |
| `arxiph-store` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:11`) |
| `arxiph-ipc` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:21`) |
| `arxiph-theme` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:18`) |
| `arxiph-agent` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:15`) |
| `arxiph-mcp` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:15`, `src/main.rs:6`) |
| `arxiph-app` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:11`, `src/main.rs:10`) |
| `arxiph-cli` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:13`, `src/main.rs:6`, `src/bin/arxiph.rs:6`) |
| `arxiph-native-host` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:20`, `src/main.rs:10`) |
| `arxiph-wasm` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:14`) |
| `arxiph-import` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:12`) |
| `arxiph-watchtower` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:22`) |
| `arxiph-ssh` | `#![forbid(unsafe_code)]` | None | Verified (`src/lib.rs:19`) |
| `arxiph-platform` | `#![deny(unsafe_code)]` | Documented `// SAFETY:` blocks only in `hardening/mod.rs` (`setrlimit`, `prctl`, `ptrace`, `SetErrorMode`) and `ipc/{peer,security}.rs` (Windows `OpenProcess`, `EqualSid`, `GetTokenInformation`, `ConvertSidToStringSidW`, `CloseHandle`, `LocalFree`). | Verified (`src/lib.rs:16`) |
| `arxiph-ffi` | `#![deny(unsafe_code)]` | Handwritten `unsafe` strictly limited to Android JNI entrypoints (`android_jni.rs:27,50,74,79`) with `// SAFETY:` comments; other modules allow `unsafe_code` solely for UniFFI 0.31 proc-macro generated `FfiConverter`/`extern "C"` shims. | Verified (`src/lib.rs:19`) |
| `arxiph-win-plugin` | *(Wave 5 `W5-WIN-PLUGIN`)* | At base `6132bc0` contains zero `unsafe` (24-line placeholder without `#![deny(unsafe_code)]`); Wave 5 Contract §6.3 requires `#![deny(unsafe_code)]` with all `unsafe` confined strictly to `#[cfg(windows)]` (`com_server.rs`, `webauthn_dll.rs`) + `// SAFETY:`. | Verify at Integrator Gate |
| `xtask` | Build/token tool | Not shipped in any Arxiph binary. | Read-only |

Workspace lints in `Cargo.toml:19-26` enforce `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `clippy::dbg_macro = "deny"`, and `clippy::undocumented_unsafe_blocks = "deny"`.

### 6.2 Dependency Pinning, `rmcp` Isolation & License Policy

- **Single-Rev Pins:** All 11 Private Base crates in root `Cargo.toml:43-53` are uniformly pinned to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`; all 3 Rune crates (`Cargo.toml:56-79`) are uniformly pinned to `9f5126a8ce8e92dda7b061b36487900e30b3219a`.
- **`rmcp` Isolation:** `rmcp = "=3.17.0"` is enabled strictly when `arxiph-agent/mcp` is active (i.e., `arxiph-mcp` only). Zero edges exist in `arxiph-app`, `arxiph-ffi`, `arxiph-wasm`, `arxiph-cli`, or default `arxiph-agent`.
- **Upstream `axum` Note (Carried Forward from W4):** `privatebase-sync-engine@f51b6f8f` unconditionally depends on `axum`/`relay-server`; tracked as Upstream Ask #1 (`docs/contracts/wave-5.md §4.2`) to feature-gate out of mobile/desktop clients.
- **`deny.toml` Policy (`deny.toml:1-45`):** Permits only permissive OSI licenses (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `Zlib`, `CC0-1.0`, `BSL-1.0`, `Unicode-3.0`, `OpenSSL`, `CDLA-Permissive-2.0`), denies unknown registries and unknown git sources (only `crates.io`, `anomalyco/rune.git`, `BaseDatum/privatebase.git` allowed), and configures RustSec advisory checks.
- **Static Hygiene Scan Results (Base `6132bc0`):**
  - `todo!()` / `unimplemented!()` in `crates/`: **0 matches**
  - `#[ignore]` in `crates/`: **0 matches**
  - Legacy pre-rename platform identifiers in `crates/`: **0 matches**
  - `pb_sec_*` secret keys in `crates/`: **0 matches**
  - Non-test `.unwrap()` / `.expect()` in `crates/`: **0 matches** (all verified matches are inside `#[cfg(test)]` or `tests/`)
  - **`cargo audit` (0.22.1 installed on Machine 333):** Not executed by this no-compile writer lane; mandatory in Integrator Gate Step 7 (`docs/contracts/wave-5.md §11`).

---

## 7. Security Findings Register

### 7.1 Findings Fixed in `W5-SEC-AUDIT` Owned Extension Files

| ID | Severity | Location | Exploit / Risk Scenario | Fix Applied |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-EXT-01** | **High** | `extension/src/content/index.ts:202-207` (pre-fix) | `content.js` runs with `"all_frames": true`, and `tabs.sendMessage(tabId, payload)` broadcasts `APPLY_FILL_FROM_POPUP` to all frames in the active tab. Previously `content/index.ts` checked `sec.eligible` and `sec.isInsecureHttp` but did **not** reject `sec.isCrossOriginFrame`, allowing a malicious third-party iframe containing a visible `<input type="password">` to consume top-frame credentials when the user triggered popup autofill or `Ctrl/Cmd+Shift+L`. | Added `evaluatePopupFillFrameSecurity(...)` in `extension/src/content/index.ts`, rejecting `sec.isCrossOriginFrame` on every `APPLY_FILL_FROM_POPUP` message; regression-tested in `extension/tests/security_hardening.test.ts`. |
| **SEC-EXT-02** | **Medium** | `extension/src/content/index.ts:252,274` (pre-fix, W4-SR §3.2) | MAIN-world `passkey_hook.ts` bridge relays hardcoded `userGesture: true`, allowing a malicious page to silently spam `PASSKEY_CREATE_REQUEST` / `PASSKEY_GET_REQUEST` modals without any user activation (mitigated on desktop by mandatory approval modal, but violating defense-in-depth). | Added `hasActiveUserGesture()` reading live `navigator.userActivation?.isActive ?? false` and routed both create/get relays through `relayPasskeyBridgeMessage(...)`; regression-tested in `extension/tests/security_hardening.test.ts`. |
| **SEC-EXT-03** | **Medium** | `extension/src/popup/index.ts:404-411` (pre-fix, W4-SR §3.4) | Popup generator "Copy" button called `navigator.clipboard?.writeText(...)` directly, leaving freshly generated passwords in OS clipboard history/cloud-sync managers without concealment markers or 30-second auto-clear. | Added `POPUP_COPY_GENERATED` message (`messages.ts`), `BackgroundService.handlePopupCopyGenerated` routing to `clipboard_copy` (`concealed: true`, `clear_after_secs: 30`), and `copyGeneratedSecret(...)` in `popup/index.ts` which never bypasses desktop `user_denied` and falls back to browser clipboard only when desktop IPC is unavailable with an honest banner. |
| **SEC-EXT-04** | **Low** | `extension/src/content/passkey_hook.ts:139,222-260` (pre-fix, W4-SR §3.1) | `passkey_hook.ts` dropped WebAuthn PRF `extensions.prf.eval.{first,second}` inputs (breaking PRF-based RP key derivation) and returned `new ArrayBuffer(0)` from `getAuthenticatorData()` on create responses. | Implemented `extractPrfEvalInputs(...)`, `serializePasskeyCreateOptions(...)`, `serializePasskeyGetOptions(...)`, and a depth-bounded pure-TS CBOR map parser `extractAuthDataFromAttestationObject(...)` feeding `getAuthenticatorData()`; regression-tested in `extension/tests/security_hardening.test.ts`. |
| **SEC-EXT-05** | **Low** | `extension/src/background/index.ts:96-102` (pre-fix, W4-SR §3.3) | Declared shortcut `arxiph-fill-active` (`Ctrl/Cmd+Shift+L`) was silently ignored by `commands.onCommand`. | Implemented `BackgroundService.handleFillActiveTab(...)` and `dispatchBackgroundCommand(...)`, enforcing HTTPS/loopback URL checks, opening popup on locked/unpaired/0/multiple matches, and pushing `APPLY_FILL_FROM_POPUP` (`allowInsecureHttp: false`) only for a unique secure match. |

### 7.2 Open Findings in Non-Owned Files (Actionable Integrator Asks)

Per Wave 5 Contract §5, `W5-SEC-AUDIT` did **not** edit any file below. Exact patches are provided here and mirrored in `lane-reports/W5-SEC-AUDIT.md §4`.

| ID | Severity | Location | Exploit / Risk Scenario | Exact Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **High** | `crates/arxiph-app/src/desktop/ipc_server.rs:814-843` (`ItemGet`) and `:858-903` (`TotpCode`) | **Post-lock secret disclosure & 60s plaintext retention across approval wait.** Both `IpcRequest::ItemGet { include_secrets: true }` and `IpcRequest::TotpCode` decrypt the full `VaultItem` (and clone `totp_secret`) *before* awaiting the 60-second `request_owner_approval(...)` modal, keep those decrypted secrets resident in RAM during the wait, never check `!item.metadata.is_deleted()`, and **never re-check `vault.is_locked()` after approval**. If the vault locks during the prompt (idle timeout, sleep, `Cmd+L`, or `IpcRequest::Lock`), approving still returns the pre-lock decrypted password/notes/TOTP code! | Mirror `ApproveAgentDisclosure` (`ipc_server.rs:928-1029`) and `handle_ssh_sign` (`ipc_server.rs:1850-1953`): (1) reject `item.metadata.is_deleted()` before prompting; (2) capture only `item.metadata.title` (and `has_totp: bool` for `TotpCode`), then `drop(item)` (and drop `totp_secret`) *before* `request_owner_approval(...)`; (3) after approval returns `true`, call `require_unlocked_vault(vault_slot)` and re-fetch `fresh_item` (checking `!fresh_item.metadata.is_deleted()`) before building `ItemDetail` or computing `totp.code_at(now_unix_secs())`. |
| **SEC-02** | **Medium** | `crates/arxiph-app/src/desktop/ipc_server.rs:695-703` (`IpcRequest::Lock`) | `IpcRequest::Lock` calls `vault.lock()` and queues `WorkerEvent::VaultLocked`, but does **not** immediately call `approvals.cancel_all()`. In-flight approval prompts remain open until the UI drains `VaultLocked` (directly compounding **SEC-01**). | Call `approvals.cancel_all();` inside the `IpcRequest::Lock` match arm right after `vault.lock()` (matching `worker.rs:540,642`). |
| **SEC-03** | **Medium** | `crates/arxiph-platform/src/ipc/credentials.rs:309-320, 348-358, 364-378, 410-416, 513-534` | **Windows pairing-file ACL & Unix TOCTOU hardening gaps.** (a) `tighten_windows_file_acl` (`:513-534`) builds the `icacls.exe` principal from untrusted environment variables `USERDOMAIN`/`USERNAME` instead of the verified current process token SID (`security::current_process_user_sid_string()`, already in `crates/arxiph-platform/src/ipc/security.rs:90`), and resolves `"icacls.exe"` via `PATH` rather than `%SystemRoot%\System32\icacls.exe`. (b) `write_secure_file_atomic` (`:410-414`) writes secret bytes to the temp file *before* tightening Windows ACLs (brief inheritance window), and `ensure_secure_config_dir` (`:309-320`) does not restrict directory ACLs on Windows. (c) `verify_existing_secure_file` (`:348-358`) checks `(mode & 0o077) != 0` on Unix without checking `meta.uid() == geteuid()`, and `load()` calls `symlink_metadata` then `File::open` separately without `O_NOFOLLOW` + `file.metadata()` on the opened FD. | (a) On Windows, pass `*{sid}:(F)` using `crate::ipc::security::current_process_user_sid_string()?` to `PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32\\icacls.exe")`, and tighten ACLs on the empty temp file *before* `write_all` (as well as tightening the config dir). (b) On Unix, open with `O_NOFOLLOW` (`OpenOptionsExt::custom_flags(libc::O_NOFOLLOW)`), inspect `file.metadata()` on the opened handle, and verify `meta.uid() == nix::unistd::geteuid().as_raw()` alongside `(mode & 0o077) == 0`. |
| **SEC-04** | **Medium** | `crates/arxiph-cli/src/main.rs:11`, `crates/arxiph-cli/src/bin/arxiph.rs`, `crates/arxiph-mcp/src/main.rs:11`, `crates/arxiph-native-host/src/main.rs:80` | Only `arxiph-app/src/main.rs:71` calls `arxiph_platform::hardening::harden_current_process()`. The `arx`/`arxiph` CLI, `arxiph-mcp`, and `arxiph-native-host` binaries all handle plaintext secrets (master passwords, `CX_SESSION` tokens, X-Wing pairing keys, disclosed vault secrets) without disabling OS core dumps (`RLIMIT_CORE=0`), `PR_SET_DUMPABLE=0`, `PT_DENY_ATTACH`, or Windows crash dialogs. | Invoke `let _ = arxiph_platform::hardening::harden_current_process();` at the start of `main()` in `arxiph-cli` (`main.rs` + `bin/arxiph.rs`), `arxiph-mcp` (`main.rs`), and `arxiph-native-host` (`main.rs`). |
| **SEC-05** | **Medium** | `crates/arxiph-mcp/src/approval.rs:210, 283-293, 302, 452-466` | **Concurrent `stashed_secret` slot race in `IpcOwnerApprover`.** A single `Arc<Mutex<Option<StashedIpcSecret>>>` is shared across all concurrent `arxiph_request_secret` calls (e.g., over Streamable HTTP or pipelined stdio). Call B entering `request_approval` calls `self.clear_stash()` (`:302`), wiping Call A's just-approved secret before `resolve_field` reads it (or racing on identical `(item_id, field)` calls). | Replace the single `Option<StashedIpcSecret>` with a per-request correlation key (e.g., `HashMap<Uuid, StashedIpcSecret>` keyed by a request token carried in `DisclosureDecision::Approved`, or serialize `request_approval` + `resolve_field` with an async `tokio::sync::Mutex` in `ArxiphMcpHandler::handle_request_secret`). |
| **SEC-06** | **Low** | `crates/arxiph-watchtower/src/hibp/mod.rs:247-250` | `response.text().await` reads an unbounded HTTP response body from the HIBP Range API (or a custom `base_url`), risking OOM DoS if a misconfigured endpoint or MITM local proxy streams gigabytes. | Stream chunks (or check `content_length` + read bounded chunks) up to a hard cap (e.g., `const MAX_HIBP_RANGE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;`) and reject oversized responses with `WatchtowerError::InvalidResponse`. |
| **SEC-07** | **Low** | `crates/arxiph-ffi/src/vault.rs:348, 420` | `FfiVaultHandle::reveal_credential` (`:348`) and `generate_totp` (`:420`) fetch `vault.get_item(parsed_id)` without rejecting `item.metadata.is_deleted()` (unlike `lookup_for_uri` at `:286`), permitting revelation of trashed items if a caller retains a stale `item_id`. | Reject `if item.metadata.is_deleted() { return Err(FfiError::NotFound { ... }); }` in both `reveal_credential` and `generate_totp`. |
| **SEC-08** | **Low** | `crates/arxiph-store/src/travel/purge.rs:284, 738` | (a) `load_state_file` (`:284`) reads the Travel Mode manifest with unbounded `fs::read` and without verifying Unix `0o077` mode bits; tampering with `db_path`/`resync_peers` could redirect re-sync on Travel Mode disable. (b) `count_files_recursive` (`:738`) calls `entry.metadata()` (follows symlinks) instead of `fs::symlink_metadata(entry.path())`, risking symlink loops during purge file counting. | (a) Enforce a 1 MiB size cap and Unix `(mode & 0o077) == 0` + owner UID check in `load_state_file`. (b) Use `fs::symlink_metadata(entry.path())` in `count_files_recursive` so symlinks are never traversed. |
| **SEC-09** | **Info** | `extension/manifests/safari.manifest.json:17` (W4-SR §3.5) | `"persistent": false` alongside `"service_worker": "background.js"` produces a deprecation warning in Safari 16.4+. Intentionally preserved in Wave 5 per Contract §12 Q3 so `extension/tests/manifests_and_safari.test.ts:73` stays untouched. | Post-Wave-5 owner decision: when dropping Safari 15.4–16.3 support, remove `"persistent": false` from `safari.manifest.json` and update `manifests_and_safari.test.ts:73` in one commit. |
| **SEC-10** | **Info** | `crates/arxiph-app/src/views/responsive.rs:206-214, 255-264` (W4-SR §3.6) | On Compact `< 640 pt` phone viewports, the 4 Wave 4 feature views (`Watchtower`, `Shared Vaults`, `Import/Export`, `Passkeys`) have no header trigger calling `state.responsive.open_detail()` to reach their right-hand inspector pane. Tracked per Contract §12 Q4. | Add a Compact header `"Inspector"` button (or call `open_detail()` on item selection) in a post-Wave-5 Rune polish commit verified with `--snap` at `390x844`. |
| **SEC-11** | **Info** | `crates/arxiph-win-plugin/src/lib.rs` (base `6132bc0`) | Base placeholder lacks `#![deny(unsafe_code)]`; Wave 5 `W5-WIN-PLUGIN` is responsible for adding `#![deny(unsafe_code)]` and confining all `unsafe` COM/`webauthn.dll` calls inside `#[cfg(windows)]` with `// SAFETY:` comments. | Integrator verifies `#![deny(unsafe_code)]` and zero non-Windows `unsafe` in `crates/arxiph-win-plugin/` during Wave 5 Gate Step 7. |
