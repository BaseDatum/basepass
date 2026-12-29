# BasePass — Feature Survey, Vault Cryptography Design & Rust Library Selection

> **Scope:** Product feature matrix (MVP / v1 / Later), end-to-end vault cryptographic architecture aligned with the **Private Base** engine, and recommended Rust crate stack (one choice per need).
> **Status:** Research & Architecture Specification.

---

## 1. Executive Summary & Architectural Principles

**BasePass** is the showcase consumer and prosumer application built on **Private Base** — an end-to-end encrypted, local-first, post-quantum-ready SQLite synchronization engine written in Rust (`edition = "2024"`, `rust-version = "1.94"`, `unsafe_code = "forbid"` in core crates). BasePass ships as a native GPU-accelerated desktop application (`anomalyco/rune`) and a full-featured CLI, targeting parity with leading password managers while showcasing capabilities unique to Private Base.

### Key Findings

1. **Private Base already implements ~70% of BasePass's cryptographic foundation.**
   Inspecting the Private Base workspace reveals production implementations of:
   - **At-rest encrypted SQLite** (`encrypted-sqlite`, page-in-place XChaCha20-Poly1305 with 40-byte reserved nonce+tag, WAL/journal encryption, OS keystore wrapping).
   - **Multi-gate local unlock envelope** (`device-keys::unlock_envelope` + `sync-engine::app_lock`), wrapping a 256-bit `UnlockBundleKey` (`UBK`) under Argon2id (`64 MiB, t=3, p=1`), platform biometrics (`BiometricProvider`), and composable `KeyGate`s (including WebAuthn Passkey PRF), bound to a non-migrating OS-keystore secret (`<slot>.unlock-bind`), with persisted exponential backoff, idle/sleep/screen-lock triggers, and `SecretHandle` zeroizing registries.
   - **Hybrid post-quantum sync & recovery** (`sealed-envelope` + `device-keys::recovery` + `privatebase-auth`): X-Wing (`X25519 + ML-KEM-768`) HPKE key wrapping, composite Ed25519 + ML-DSA-65 signatures, 24-word BIP-39 Recovery Kits, M22 Passkey PRF double-ceremony enforcement (refusing passkey as sole factor), platform restore-only keys, and optional Shamir quorum recovery for teams.
   - **Encrypted Share Links** (`link-core` + `sync-engine::links`): zero-knowledge view links (`LinkMode::View`) with fragment-carried secrets (`#`), optional Argon2id link passphrases, expiry, `max_opens`, and revocation; plus collaborative edit links (`LinkMode::Edit`) backed by per-share encrypted sync streams.
   - **Per-column value history & secret columns** (`privatebase::secrets_lock`), giving BasePass password history and redacted-by-default secret handles with zero custom SQL triggers.

2. **What BasePass must layer on top of Private Base:**
   - **Per-item Data Encryption Keys (Item DEKs)** wrapped under a Vault Key (personal or shared-vault `ShareKey`), enabling selective item sharing, fine-grained key rotation, and defense-in-depth inside the encrypted SQLite database.
   - **Asymmetric request sealing for Sensitive Data Requests:** Private Base's `LinkMode::Edit` allows a recipient to join and write back rows, but *anyone* holding the link fragment can read the shared stream. BasePass layers ephemeral **X-Wing HPKE** sealing (reusing `sealed-envelope::hpke_wrap`) onto collaborative request links so respondents encrypt their secrets to the requester's public key and **only the requester can decrypt submissions**.
   - **Native Rust `BiometricProvider` and WebAuthn PRF `KeyGate` adapters** for desktop (`rune` GUI + CLI): Private Base's existing biometric providers are Swift/Kotlin/.NET SDK wrappers; BasePass needs native Rust bindings for macOS/iOS (`security-framework` + `objc2-local-authentication` + `objc2-authentication-services`), Windows (`windows` WinRT/NCrypt/WebAuthn), and Linux (`webauthn-authenticator-rs` CTAP2 + master-password fallback).
   - **Password-manager domain features:** TOTP (`totp-rs`), passkey vault authenticator (`passkey-authenticator` from 1Password's `passkey-rs`), password/passphrase generation (EFF Diceware + CSPRNG), strength analysis (`zxcvbn`), HIBP k-anonymity breach checks, PSL-aware URI matching (`psl` + `url`), multi-manager importers (`keepass`, 1PUX, Bitwarden/Proton/Apple/Dashlane JSON/CSV, FIDO CXF), SSH agent, and browser/OS autofill.

### Core Design Principles

- **Reuse Private Base first, never fork primitives:** Pin BasePass to the exact RustCrypto / PQ / `zeroize` / `argon2` / `chacha20poly1305` versions in the Private Base workspace to prevent duplicate crypto dependency trees.
- **No key escrow, ever:** Align strictly with Private Base's zero-escrow invariant; enforce a non-passkey companion recovery factor (24-word BIP-39 Recovery Kit or FIDO2 hardware key) whenever WebAuthn PRF unlock is enrolled.
- **Defense-in-depth encryption:** Local DB pages are encrypted by Private Base (`LocalDbKey`), synced payloads are encrypted under `DataKey`/`ShareKey`, and sensitive item fields carry per-item AEAD wrapping under `ItemDEK` so memory exposure, query logging, or accidental table dumps never leak plaintext secrets.
- **Minimal custom crypto:** Build strictly on audited, maintained Rust crates (one canonical choice per capability).

---

## 2. Modern Password Manager Feature Survey & BasePass Roadmap Matrix

### 2.1 Competitor Landscape Overview

We surveyed six reference password managers representing the full spectrum of open-source, commercial, privacy-focused, OS-native, and offline-first paradigms:

| Manager | Model & License | Sync / Storage | Standout Strengths | Notable Gaps / Tradeoffs |
| :--- | :--- | :--- | :--- | :--- |
| **Bitwarden** ([bitwarden.com](https://bitwarden.com)) | Open-source (GPL-3.0 / AGPL-3.0 client & server); self-hostable | Cloud or self-hosted; Argon2id/PBKDF2; WebAuthn PRF login | Generous free tier; **Bitwarden Send** (encrypted text/file links); **native SSH Agent** (shipped 2025); strong CLI & browser extensions; Emergency Access; FIDO CXF contributor | Cloud-centric architecture (no true P2P/local-first CRDT sync); UI density lags 1Password; no Travel Mode |
| **1Password** ([1password.com](https://1password.com)) | Proprietary; Rust core (`passkey-rs` open-sourced MIT/Apache-2.0) | Cloud-only; Secret Key (128-bit) + Master Password (PBKDF2-HMAC-SHA256) | Gold-standard UX; **Watchtower**; **Travel Mode**; best-in-class **SSH Agent** & Git signing; **Psst!** item-share links; Developer CLI (`op`) & secret references; FIDO CXF co-editor | Closed source; no free tier; no self-hosting; no native sensitive-data *request* links |
| **Proton Pass** ([proton.me/pass](https://proton.me/pass)) | Open-source clients (GPL-3.0), proprietary backend | Proton E2EE cloud (OpenPGP / AES-GCM) | Built-in **email aliases** (SimpleLogin); **Secure Links** (E2EE item sharing); **Pass Monitor** (dark-web/HIBP); **Emergency Access** (2025); passkeys; SSH key storage; file attachments | Tied to Proton account ecosystem; no Travel Mode; SSH agent still maturing; no local-first/LAN sync |
| **Apple Passwords** ([apple.com](https://www.apple.com)) | Proprietary OS-native app (macOS 15+, iOS 18+, visionOS, iCloud for Windows) | iCloud Keychain E2EE (Secure Enclave + HSA2) | Zero-friction OS autofill & native passkeys; Shared Password Groups (Family); Wi-Fi QR & verification codes; early **FIDO CXF** credential exchange adoption; free | Strict Apple lock-in; basic item types (logins, passkeys, TOTP, Wi-Fi — no rich secure notes, attachments, cards, identities, SSH agent, CLI, or external share links) |
| **KeePassXC** ([keepassxc.org](https://keepassxc.org)) | Fully open-source (GPL-2.0/3.0), C++ | Local-first `.kdbx` (KDBX4, Argon2id + ChaCha20/AES-256 + Twofish); BYO sync | True offline-first sovereignty; hardware key (YubiKey HMAC-SHA1) unlock; built-in **SSH Agent**; passkeys via browser extension; **KeeShare**; strong password generator & HIBP | Manual file sync prone to conflicts without CRDTs; no native mobile apps; no web Sends or request links; dated desktop UI |
| **Dashlane** ([dashlane.com](https://www.dashlane.com)) | Proprietary | Cloud-only; Argon2id + AES-256-GCM | Strong autofill accuracy; **Passwordless master-password-free login** (device/passkey-first); dark-web monitoring & VPN bundle; enterprise SSO/SCIM & audit logs; CLI | No free desktop tier (narrow free tier); no SSH agent; no Travel Mode; no self-hosting or local-first mode |

---

### 2.2 Comprehensive Feature Matrix (MVP / v1 / Later)

**Legend:** `Yes` = full native support · `Partial` = limited / plugin / basic storage only · `Paid` = paid tier only · `No` = absent.
**BasePass Target Phases:**
- **MVP:** Showcase-ready local-first desktop (`rune`) + CLI password manager with complete core vault, Private Base sync, Sends, Sensitive Data Requests, multi-gate unlock, TOTP, passkey storage, attachments, URI matching, import/export, and security hygiene.
- **v1:** Daily-driver parity for technical and consumer users — browser extension & OS autofill, SSH agent, HIBP breach monitoring, password health/Watchtower, shared vaults, trash & item history UI, FIDO CXF/CXP exchange.
- **Later:** Team/family governance & advanced operational features — emergency access, orgs/RBAC & audit logs, Travel Mode, email aliasing, mobile apps (iOS/Android), enterprise SSO/SCIM.

| Category | Feature | Bitwarden | 1Password | Proton Pass | Apple Passwords | KeePassXC | Dashlane | **BasePass Target** |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Core Vault** | Logins (user/pass/URIs/notes) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** |
| | Secure Notes (Markdown) | Yes | Yes | Yes | No | Yes | Yes | **MVP** |
| | TOTP Authenticator (2FA codes + QR scan/import) | Paid | Yes | Paid | Yes | Yes | Yes | **MVP** |
| | Passkeys stored in vault (WebAuthn authenticator) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** (storage + sign API); **v1** (browser/OS inject) |
| | Password & Passphrase Generator (CSPRNG + EFF Diceware) | Yes | Yes | Yes | Partial | Yes | Yes | **MVP** |
| | File Attachments (encrypted blobs) | Paid | Yes | Paid | No | Yes | Yes | **MVP** (via Private Base `blob-chunks`) |
| | Website URI Matching (domain/host/exact/regex/never) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** |
| | Custom Fields (text, hidden, boolean, linked, TOTP) | Yes | Yes | Yes | No | Yes | Partial | **MVP** |
| | Credit Cards & Identities | Yes | Yes | Yes | Partial | Partial | Yes | **MVP** (schema + forms) |
| | SSH Keys & API Credentials / Env Secrets | Yes | Yes | Yes | No | Yes | Partial | **MVP** (storage + CLI env inject); **v1** (SSH agent) |
| **Organization** | Vaults / Collections / Folders | Yes | Yes | Yes | Partial | Yes | Partial | **MVP** (vaults + folders) |
| | Tags & Favourites | Partial | Yes | Partial | No | Yes | No | **MVP** |
| | Full-text Local Search & Quick Switcher | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** |
| | Trash / Soft-delete with auto-purge | Yes | Yes | Yes | Yes | Yes | No | **MVP** |
| | Item & Password History (versioning & restore) | Yes | Yes | Paid | No | Yes | Yes | **MVP** (Private Base `column_history`) |
| **Unlock & Auth** | Master Password (Argon2id) | Yes | Yes (PBKDF2) | Yes | No (OS) | Yes | Yes | **MVP** |
| | Platform Biometrics (Touch ID / Face ID / Win Hello) | Yes | Yes | Yes | Yes | Partial | Yes | **MVP** (macOS/Win); **Later** (iOS/Android) |
| | Passkey Unlock (WebAuthn PRF) | Yes | Partial | No | N/A | Partial (HMAC) | Yes | **MVP** |
| | Recovery Key / 24-Word Recovery Kit | Partial | Yes (Emergency Kit) | Yes | Yes | Partial (keyfile) | Yes | **MVP** (Private Base BIP-39 Kit) |
| | Auto-lock (idle, sleep, screen lock, background) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** (Private Base `LockConfig`) |
| | Clipboard Auto-clear (with OS concealed pasteboard) | Yes | Yes | Yes | Partial | Yes | Yes | **MVP** |
| **Sharing & Sends** | **Sends** (E2EE link for text/secret/file, expiry, max views, password) | Yes | Yes (Psst!) | Yes (Secure Links) | No | No | Partial | **MVP** (Private Base `share_link` `View`) |
| | **Sensitive Data Requests** (create link -> other party submits secrets -> only requester decrypts) | No | No | No | No | No | No | **MVP** (Signature differentiator: `share_link` `Edit` + X-Wing HPKE) |
| | Shared Vaults (family / team live sync) | Yes | Yes | Yes | Yes | Partial (KeeShare) | Yes | **v1** (Private Base `shares` + RBAC) |
| **Security & Health** | Password Strength Scoring (offline `zxcvbn`) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** |
| | Password Health Report (weak, reused, old, missing 2FA, HTTP) | Paid | Yes | Paid | Yes | Partial | Yes | **v1** |
| | Breach Monitoring (HIBP k-anonymity password & email check) | Paid | Yes | Paid | Yes | Yes (opt-in) | Yes | **v1** |
| | Watchtower / Passkey Upgrade Alerts & 2FA Directory | Partial | Yes | Partial | Yes | No | Partial | **v1** |
| | Travel Mode (temporarily purge non-travel vaults on device) | No | Yes | No | No | No | No | **Later** |
| **Autofill & Integrations** | Browser Extension (Chrome, Firefox, Safari, Arc/Brave) | Yes | Yes | Yes | Yes | Yes | Yes | **v1** (Native Messaging to BasePass daemon) |
| | OS Autofill (macOS AutoFill Provider / iOS / Android) | Yes | Yes | Yes | Yes | Partial (Auto-Type) | Yes | **v1** (macOS); **Later** (iOS/Android) |
| | Built-in SSH Agent (`SSH_AUTH_SOCK` + Git commit signing) | Yes | Yes | Roadmap | No | Yes | No | **v1** |
| | Developer CLI (`basepass get/run/inject/send/request`) | Yes | Yes (`op`) | Partial | No | Yes (`keepassxc-cli`) | Yes | **MVP** (core CRUD/unlock/send/request/import); **v1** (`run`/secret-ref injection) |
| **Portability** | Import from Bitwarden, 1Password (1PUX/CSV), KeePass (KDBX), Proton Pass, Apple, Dashlane, Chrome/Firefox CSV | Yes | Yes | Yes | Partial | Yes | Yes | **MVP** (KDBX, Bitwarden JSON, 1PUX, generic/Chrome/Apple/Proton/Dashlane CSV) |
| | Encrypted & Plaintext Export (BasePass JSON, Bitwarden JSON, CSV) | Yes | Yes | Yes | Partial | Yes | Yes | **MVP** |
| | FIDO Credential Exchange (CXF / CXP for passkeys) | Yes | Yes | Partial | Yes | Roadmap | Partial | **v1** |
| **Governance & Extras** | Emergency Access (trusted contact waiting-period takeover) | Paid | Partial (Admin/Kit) | Yes | Partial (Legacy) | No | No | **Later** (built on Private Base delayed-removal / quorum primitives) |
| | Organizations, RBAC & Cryptographic Audit Log | Paid | Paid | Paid | No | No | Paid | **Later** (Private Base `share_roles` + `audit-export`) |
| | Email Masking / Hide-my-email Aliases | Partial (3rd party) | Partial (Fastmail) | Yes (native) | Yes (iCloud+) | No | No | **Later** (3rd-party API plugin) |
| | Local-First P2P / LAN Sync + Offline Resilience | No | No | No | No | Partial (manual) | No | **MVP** (Native Private Base capability) |

---

### 2.3 BasePass Signature Differentiators on Private Base

1. **Zero-Knowledge Sends (`LinkMode::View`):**
   Unlike Bitwarden Send (which uploads ciphertext to a central server and requires an account/subscription for file sends), BasePass Sends use Private Base's `share_link(target, LinkOptions { mode: LinkMode::View, .. })`. The 256-bit `LinkSecret` travels strictly in the URL fragment (`#...`, never sent to HTTP servers), supports optional 5-word BIP-39 Argon2id passphrases, configurable expiry (`30m`..`30d`), `max_opens` (enforced by sender devices), instant revocation, and works over LAN, relay, or offline encrypted object store — for both text secrets and encrypted `blob-chunks` file attachments.

2. **Sensitive Data Requests (`LinkMode::Edit` + Ephemeral X-Wing HPKE):**
   No major password manager offers a native, zero-knowledge **"Request a Secret"** workflow where an external person (e.g., an accountant, client, vendor, or family member *without* a BasePass account) opens a link in a web browser, enters credentials/card/API key/files, and submits them so **only the requester can decrypt**. By combining a Private Base collaborative link (`LinkMode::Edit` hosted at BasePass's `link_base` web viewer) with an ephemeral X-Wing (X25519 + ML-KEM-768) public key generated by the requester, BasePass delivers a genuinely unique, post-quantum-secure capability (detailed cryptographically in §3.3).

3. **Local-First Sovereignty with Post-Quantum Sync & Zero Escrow:**
   Combines KeePassXC's local-first offline resilience with 1Password/Bitwarden's seamless multi-device CRDT sync — backed by Private Base's hybrid post-quantum primitives (X-Wing KEM, Ed25519 + ML-DSA-65 signatures, XChaCha20-Poly1305 AEAD, size-bucket padding).

---

### 2.4 Data Model, Import/Export & Ecosystem Interoperability

- **Unified Vault Item Schema (stored in Private Base synced SQLite tables):**
  - `vaults` (id, name, icon, kind: personal|shared, travel_safe, created_at, updated_at)
  - `items` (id UUIDv7, vault_id, item_type: login|note|card|identity|ssh_key|api_credential|passkey, title, favourite, trashed_at, **wrapped_item_key**, **encrypted_payload** [declared as Private Base secret column], search_tokens_encrypted_or_local_fts, created_at, updated_at)
  - `item_uris` (id, item_id, uri_raw, match_mode: base_domain|host|starts_with|exact|regex|never, registrable_domain)
  - `item_tags` (item_id, tag)
  - `item_attachments` (id, item_id, filename_enc, mime_enc, size_bytes, blob_ref, wrapped_attachment_key)
  - `sends` (id, link_id, kind: text|file|item_snapshot, title, expires_at, max_opens, revoked_at)
  - `secret_requests` (id, link_id, title, schema_json, ephemeral_xwing_pk, wrapped_ephemeral_xwing_sk [secret column], status: open|fulfilled|revoked, expires_at)
  - `secret_request_submissions` (id, request_id, hpke_sealed_payload, submitted_at, imported_item_id)
- **Import Formats (MVP):** KeePass `.kdbx` (v3/v4 via `keepass` crate), Bitwarden JSON (unencrypted & account-restricted/password-encrypted JSON) & CSV, 1Password `.1pux` (ZIP + `export.data` JSON + attachments) & CSV, Proton Pass JSON/ZIP & CSV, Apple Passwords CSV, Dashlane JSON/CSV, Chrome/Firefox/Edge CSV.
- **Export Formats (MVP):** BasePass Encrypted Archive (`.bpass`, Argon2id + XChaCha20-Poly1305), Bitwarden-compatible JSON, standard CSV (with explicit warning).
- **Future Interoperability (v1):** FIDO Alliance **CXF / CXP** (Credential Exchange Format & Protocol — [fidoalliance.org](https://fidoalliance.org/specifications-credential-exchange-specifications/)) so users can migrate passkeys and passwords directly to/from Apple Passwords, 1Password, and Bitwarden without plaintext files.


---

## 3. Vault Cryptography Design (Coordinated with Private Base)

### 3.1 What Private Base Already Provides (Reuse vs. Build)
_TBD_

### 3.2 Complete Key Hierarchy & Wrapping Architecture
- Account Root & Sync Layer (Private Base)
- Local Unlock Envelope & Multi-Gate Wrapping (`UnlockBundleKey` + `KeyGate`s)
- Master Password Slot (Argon2id parameters, backoff, normalization)
- Passkey Unlock via WebAuthn PRF Extension (Double-Ceremony + Companion Factor)
- Platform Biometrics (macOS Touch ID / iOS Face ID & Touch ID Secure Enclave, Windows Hello, Linux fallback)
- Recovery Key / 24-Word BIP-39 Recovery Kit & Optional Company Quorum
- Per-Item Keys (DEKs), Vault-Level Keys, Shared Vaults & Attachments
_TBD_

### 3.3 Cryptographic Protocol for BasePass Sends & Sensitive Data Requests
- One-way **Sends** (text, secret, file) over Private Base Share Links
- Two-way **Sensitive Data Requests** ("requester creates link, respondent fills secrets, only requester can decrypt")
_TBD_

### 3.4 Memory Hygiene, Auto-Lock, Clipboard & Threat Model
_TBD_

---

## 4. Recommended Rust Crate Stack (One Choice Per Need)

### 4.1 Primitives Already Pinned in Private Base Workspace
_TBD_

### 4.2 Additional BasePass Crates (Matrix + Detailed Rationale)
- Password KDF (`argon2`)
- AEAD (`chacha20poly1305` / `aes-gcm` / `aes-gcm-siv`)
- Memory Zeroization & Secret Wrappers (`zeroize` + `secrecy`)
- TOTP / HOTP (`totp-rs`)
- Passkey Authenticator Storage & UV (`passkey-rs` / `passkey-authenticator`)
- WebAuthn Client & PRF Ceremony (Desktop / Native / CTAP2)
- Password & Passphrase Generation (`chbs` / `passwords` / custom CSPRNG + EFF wordlist)
- Password Strength Estimation (`zxcvbn`)
- Breach Monitoring (HIBP k-anonymity via `reqwest` + `sha1`)
- Import / Export Parsers (`keepass`, `csv`, `zip`, `serde_json`)
- Website URI Matching (`url` + `psl` / `publicsuffix`)
- OS Keychain Access (`security-framework`, `keyring`, Private Base `encrypted-sqlite::keystore`)
- Platform Biometrics (`objc2-local-authentication` + `security-framework`, `windows`, Linux fallback)
- CLI UX & Clipboard (`clap`, `inquire`, `arboard`)
_TBD_

---

## 5. Open Questions for the Owner

_TBD_

---

## 6. Proposed Implementation Work Packages

_TBD_
