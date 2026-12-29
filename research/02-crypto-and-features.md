# BasePass Research Report 02: Password Manager Features, Vault Cryptography & Rust Libraries

**Date:** 2026-12-29
**Status:** Complete
**Platforms (Hard Requirement):** Linux, macOS, Windows, iOS, Android

---

## Executive Summary

BasePass can deliver a category-leading, local-first, post-quantum-hybrid password manager across **Linux, macOS, Windows, iOS, and Android** by building directly on Private Base's already-audited cryptography and storage engine rather than reinventing core security primitives:

1. **Leverage Private Base's Built-In Vault Primitives (with One Critical Wiring Requirement):** Private Base already provides `XChaCha20-Poly1305` encrypted SQLite (`PBPAGE02`/`PBTEMP01`), 5-platform `OsKeystore`, multi-slot `.privatebase-lock` (`ORCHLK01`) unlock envelopes (Argon2id + Biometrics + Passkey PRF + custom `KeyGate`s), M22 passkey PRF safety rules, 24-word BIP-39 Recovery Kits (with printable PDF/QR), synced Column History, Secret Columns, chunked E2EE `BlobRef` attachments, and `share_link` Sends. **Critical finding:** BasePass MUST use `sync_engine::VaultedDatabase` (not the API-gate-only `privatebase` Rust quickstart wrapper) so locking actually closes SQLite and evicts `LocalDbKey` and wire `DataKey`s from RAM and the OS keystore.
2. **Add Two Thin, High-Value BasePass Cryptographic Layers:** (a) **Per-item random 256-bit `ItemKey`s** (`XChaCha20-Poly1305`, wrapped under a per-vault `VaultItemKey` in a Private Base Secret Column, with AAD binding `vault_id || item_id || item_type || rev`) to block ciphertext-swapping across items and keep listing/search zero-plaintext for secrets; (b) **Zero-Knowledge Collaborative Secret Requests** combining Private Base collaborative links (`LinkMode::Edit`) with a **per-request X-Wing PQ-hybrid HPKE public key** signed in the link manifest so respondents submit encrypted secrets that **only the requester can decrypt**.
3. **Honest 5-Platform Support & Flagged Gaps:** Every feature is mapped across all five OSes. Major OS gaps explicitly flagged: **Linux** has no hardware-backed biometric keystore or platform passkey authenticator (mitigated via Master Password + FIDO2 `hmac-secret` USB keys); **iOS** imposes strict Autofill Extension RAM ceilings (mandating `19 MiB, t=4` Argon2id on mobile) and restricts roaming USB/NFC key PRF; **iOS/macOS/Android** system autofill & passkey provider extensions require thin native Swift/Kotlin shells calling `basepass-core` via UniFFI; **Android** requires host APK `dataExtractionRules` XML to exclude `.privatebase-lock` and `.privatebase-account.json` from Auto Backup.
4. **Mature, Aligned Rust Stack:** Reuses Private Base's pinned crypto (`argon2 0.6.0`, `chacha20poly1305 0.11.0`, `blake3 1.8.9`, `sealed-envelope`, `zeroize 1.9.2`, `url 2.5.9`, `psl 2.1.280`, `clap 4.6.10`, `reqwest 0.13.5`) and adds one vetted crate per domain: `secrecy 0.10.3`, `totp-rs 6.0.0`, `passkey-authenticator 0.6.1` (1Password), `webauthn-authenticator-rs 0.6.3`, `objc2-{local-authentication,security,authentication-services} 0.3.2`, `windows 0.62`, `eff-wordlist 1.0.3`, `zxcvbn 3.1.2`, `sha1 0.11.0` (HIBP only), `keepass 0.18.9`, `zip 9.10.1`, `csv 1.4.0`, `inquire 0.9.5`, `arboard 3.7.0` (1Password), and `ssh-key 0.7.1` + `ssh-agent-lib 0.3.0` (v1).

---

## 1. Competitive Feature Survey & BasePass Scope Matrix

### 1.1 Competitor Landscape (Bitwarden, 1Password, Proton Pass, Apple Passwords, KeePassXC, Dashlane)

Modern password managers cluster around three architectural models, each with distinct trade-offs that directly inform BasePass's positioning as the **showcase local-first, post-quantum-hybrid, end-to-end-encrypted password manager built on Private Base**:

1. **Cloud-first commercial suites (1Password, Dashlane, Proton Pass):** Polished UX, rich Watchtower / dark-web dashboards, native passkey providers, and strong enterprise/family sharing. However, all rely on centralized cloud servers as the source of truth; offline edits are either blocked or limited to read-only caches, and none offer peer-to-peer LAN sync or true local-first ownership.
   - **1Password** sets the bar for developer UX (native SSH agent, Git commit signing, `op run` secret injection, CLI), **Travel Mode**, rich item templates, and polished Watchtower auditing, backed by AES-256-GCM + a 128-bit account **Secret Key** (2SKD).
   - **Proton Pass** differentiates on Swiss privacy positioning, integrated **Hide-my-Email aliases** (SimpleLogin), generous free tier, and shared Rust core (`proton-pass-common`), though it lacks an SSH agent, Travel Mode, and cross-provider emergency access (Proton Mail required).
   - **Dashlane** focuses heavily on dark-web monitoring, VPN bundling, and enterprise credential-risk scoring, having discontinued its free tier and native desktop apps in favor of browser-extension-first workflows.
2. **Open-source cloud / self-hostable (Bitwarden):** Strongest open-source community adoption, full cross-platform coverage (desktop, mobile, browser, CLI, SDK), **Bitwarden Send** (ephemeral encrypted text/file sharing), Emergency Access, Argon2id KDF option, and early adoption of **WebAuthn PRF passkey login/unlock** and **FIDO CXP/CXF** credential exchange. Still architecturally server-centric (even when self-hosted).
3. **Platform-locked & local-file managers (Apple Passwords, KeePassXC):**
   - **Apple Passwords** (macOS 15+ / iOS 18+) sets the baseline for zero-friction biometric + passkey autofill, Wi-Fi QR sharing, and TOTP codes—at zero cost—but is locked to Apple platforms (with only a basic iCloud-for-Windows bridge and no Linux/Android support).
   - **KeePassXC** is the gold standard for offline local ownership (`.kdbx` v4 with Argon2id + ChaCha20/AES-256, YubiKey challenge-response, Auto-Type, built-in SSH agent, browser extension), but has **no built-in sync**, no mobile apps (relies on third-party Strongbox/KeePassium/KeePassDX), no native passkey autofill on mobile OSes, and no Sends or multi-user RBAC.

**BasePass's strategic whitespace:** Combine **KeePassXC's local-first sovereignty** (works 100% offline + LAN P2P sync with zero mandatory cloud), **1Password's developer & UX polish** (native GPU UI via `rune`, CLI, SSH agent, Watchtower, Travel Mode), **Bitwarden's open cryptography & Sends**, and **Private Base's unique superpowers** (post-quantum hybrid X-Wing + ML-DSA-65/Ed25519 encryption, zero-account browser-decryptable **Sends**, **Collaborative Secret Request** blind-drop links, built-in synced Column History, Secret Columns, and multi-device CRDT sync without a central authority).

---

### 1.2 Full Feature Matrix & BasePass Phasing (MVP / v1 / Later)

Legend: **Yes** = native/built-in; **Partial** = limited/paid/plugin/platform-restricted; **No** = absent.
BasePass Phasing:
- **MVP** = Required for first usable dogfood/beta release (core vault, crypto, unlock, TOTP, passkey storage, Sends, Secret Requests, CLI, basic imports, 5-platform core).
- **v1** = Required for public v1.0 launch as a competitive daily-driver password manager (browser extension, OS autofill providers on iOS/macOS/Android/Windows, full Watchtower/HIBP, SSH agent, full import/export suite including CXP/CXF, shared vaults).
- **Later** = Post-v1 expansion (Travel Mode, Emergency Access / Guardian recovery, enterprise audit/SCIM, email aliases, automated password changer).

| Category | Feature | Bitwarden | 1Password | Proton Pass | Apple Passwords | KeePassXC | Dashlane | BasePass Phase | Private Base Primitive / Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Core Items** | Logins (username, password, multiple URIs) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** | Synced SQLite + Secret Columns (`privatebase_secret_decls`) |
| **Core Items** | Secure Notes (Markdown/plain text) | Yes | Yes | Yes | Partial (notes field) | Yes | Yes | **MVP** | Synced row + optional `BlobRef` for large notes |
| **Core Items** | TOTP / HOTP Authenticator (incl. Steam) | Paid | Yes | Paid | Yes | Yes | Yes | **MVP** | `totp-rs`; QR scan/paste `otpauth://` |
| **Core Items** | Passkeys stored in vault (WebAuthn auth) | Yes | Yes | Yes | Yes | Partial (browser ext) | Yes | **MVP** (storage) / **v1** (OS providers) | `passkey-authenticator` (`1Password/passkey-rs`) |
| **Core Items** | Payment Cards & Bank Accounts | Yes | Yes | Yes | Partial (Safari Wallet) | Partial (custom) | Yes | **MVP** | Structured typed item + concealed CVV/PIN |
| **Core Items** | Identities (address, passport, driver's license) | Yes | Yes | Yes | No | Partial | Yes | **v1** | Structured typed item |
| **Core Items** | SSH Keys (Ed25519, RSA, ECDSA) | Yes | Yes | Yes | No | Yes | No | **MVP** (storage) / **v1** (agent) | `ssh-key` + `ssh-agent-lib` |
| **Core Items** | API Credentials / Env Secrets / DB Conns | Partial | Yes | Partial | No | Partial | No | **MVP** | Structured typed item; CLI `bp run` in v1 |
| **Core Items** | Custom Fields (text, hidden/concealed, TOTP, bool, date) | Yes | Yes | Yes | No | Yes | Partial | **MVP** | JSON/typed child rows; concealed fields in Secret Column |
| **Core Items** | File Attachments (encrypted blobs) | Paid | Yes | Paid | No | Yes (in KDBX) | Yes | **MVP** | Private Base `BlobRef` (`blob-chunks`, chunked E2EE) |
| **Matching & Gen** | Website URI Matching (exact, eTLD+1/base domain, host, starts-with, regex, never) | Yes | Yes | Yes | Partial (domain) | Yes | Yes | **MVP** | `url` + `psl` (already pinned in Private Base platform) |
| **Matching & Gen** | Password Generator (random chars, ambiguity filter, min rules) | Yes | Yes | Yes | Yes | Yes | Yes | **MVP** | CSPRNG (`getrandom`) unbiased rejection sampling |
| **Matching & Gen** | Passphrase Generator (Diceware / EFF wordlist) | Yes | Yes | Yes | No | Yes | No | **MVP** | EFF large wordlist (`eff-wordlist`) + BIP-39 option |
| **Matching & Gen** | Password Strength / Entropy Meter | Yes | Yes | Yes | Partial | Yes | Yes | **MVP** | `zxcvbn` (offline, zero network) |
| **Matching & Gen** | Email Aliases (Hide-my-Email) | Partial (3rd party) | Partial (Fastmail) | Yes (SimpleLogin) | Yes (iCloud+) | No | No | **Later** | Optional integration with SimpleLogin/Addy.io/Fastmail API |
| **Unlock & Crypto** | Master Password Unlock (Argon2id) | Yes | Yes (PBKDF2+SK) | Yes | No (OS auth) | Yes (Argon2id) | Yes | **MVP** | Private Base `UnlockEnvelopeV1` (`ORCHLK01`) |
| **Unlock & Crypto** | Platform Biometrics (Face ID / Touch ID / Win Hello / Android) | Yes | Yes | Yes | Yes | Partial (Touch ID/Win Hello) | Yes | **MVP** | Private Base `BiometricProvider` / `KeyGate` (Linux gap flagged) |
| **Unlock & Crypto** | Passkey Unlock (WebAuthn PRF / FIDO2 `hmac-secret`) | Yes (Web/Ext) | Partial (beta) | No | N/A | Partial (chal-resp) | Partial | **MVP** | Private Base `KeyGateKind::PasskeyPrf` + M22 double-ceremony |
| **Unlock & Crypto** | Recovery Kit (24-word BIP-39 + printable PDF/QR) | Partial (Emergency Kit) | Yes (Emergency Kit) | Yes (phrase) | Partial (Recovery Key) | Partial (keyfile) | Yes | **MVP** | Private Base `Recovery Kit` (`account-recovery.md`, built-in) |
| **Unlock & Crypto** | Auto-Lock (idle, sleep, screen lock, background, max session) | Yes | Yes | Yes | Partial (OS) | Yes | Yes | **MVP** | Private Base `LockConfig` + `MonotonicClock` + `VaultedDatabase` |
| **Unlock & Crypto** | Clipboard Auto-Clear & OS History Concealment | Yes | Yes | Yes | Partial | Yes | Yes | **MVP** | `arboard` + platform concealed/sensitive hints |
| **Sharing & Sends** | **Sends** (ephemeral E2EE text/file share links, expiry, password, max opens) | Yes (Bitwarden Send) | Yes (Psst! item share) | Yes (Item share link) | No | No | Partial | **MVP** | Private Base `share_link` (`LinkMode::View`, `link-core`) |
| **Sharing & Sends** | **Secret Requests** (collaborative blind-drop link: respondent submits secrets, only requester decrypts) | No | No | No | No | No | No | **MVP** | **Signature BasePass feature:** Private Base collaborative link + X-Wing HPKE seal to requester pubkey |
| **Sharing & Sends** | Shared Vaults / Collections (Family & Teams, RBAC) | Yes | Yes | Yes | Yes (iCloud groups) | Partial (shared file) | Yes | **v1** | Private Base `shares-v1` + `roles-v1` (`owner`/`admin`/`editor`/`viewer`) |
| **Organization** | Multiple Vaults (Personal, Work, Shared) | Partial (Orgs) | Yes | Yes | Yes (Groups) | Yes (multi-db) | Partial (Spaces) | **MVP** (multi-DB) / **v1** (UI switcher) | Private Base per-DB isolation + `LockGroup` |
| **Organization** | Tags, Folders, Favourites / Pinned Items | Yes | Yes | Partial (vaults) | Partial | Yes | Partial | **MVP** | Indexed local metadata columns + FTS5 |
| **Organization** | Item Version History (password history & restore) | Yes (pw only) | Yes (full item) | Yes (paid) | No | Yes (full entry) | No | **MVP** | Private Base synced `column-history` (`privatebase_col_history`) |
| **Organization** | Trash / Soft-Delete with Configurable Auto-Purge | Yes (30d) | Yes (30d) | Yes | Yes (30d) | Yes | No | **MVP** | `deleted_at_ms` column + background purge |
| **Security Audits** | Breach Monitoring (HIBP k-anonymity + `Add-Padding`) | Paid | Yes | Paid | Yes | Yes (manual/HIBP) | Yes | **v1** | Local SHA-1 5-char prefix + `Add-Padding: true` |
| **Security Audits** | Password Health / Watchtower (weak, reused, old, HTTP URLs, 2FA available, expiring cards) | Paid | Yes | Paid | Yes | Partial | Yes | **v1** | `zxcvbn` + local reuse hash + 2FA directory JSON |
| **Security Audits** | Emergency Access (trusted contact waiting period) | Paid | Partial (Family recovery) | Paid | Partial (Legacy) | No | Paid | **Later** | Private Base delayed-removal / guardian factor seam (`contract-recovery.md` §10) |
| **Security Audits** | Travel Mode (temporarily purge non-travel vaults from device) | No | Yes | No | No | Partial (manual) | No | **Later** | Natural fit with Private Base per-vault DBs: wipe local DB + keys, re-sync via `ORCV`/VD on return |
| **Security Audits** | Cryptographic Audit Log (exportable tamper-evident trail) | Enterprise | Enterprise | Enterprise | No | No | Enterprise | **Later** | Private Base `audit-export` + `evidence-verify` + `time-attestor` |
| **Portability** | Import (Bitwarden JSON/CSV, 1Password `.1pux`, KeePass `.kdbx`, Proton Pass, Dashlane, Chrome/Safari/Firefox CSV) | Yes | Yes | Yes | Partial (CSV) | Yes | Partial | **MVP** (BW/1P/KDBX/CSV) / **v1** (all + CXP) | `keepass` crate + `zip` + `serde_json` + `csv` |
| **Portability** | Export (Encrypted Backup, Plaintext JSON/CSV, KDBX, FIDO CXF/CXP) | Yes (incl. CXP) | Yes (1PUX + CXP) | Yes | Yes (CXP) | Yes (KDBX/CSV) | Partial | **MVP** (PB backup + JSON) / **v1** (KDBX + CXP/CXF) | Private Base `.privatebase-backup` + CXF JSON |
| **Ecosystem** | Native GUI (Desktop + Mobile) | Yes (Electron/Native) | Yes (Rust+Electron/Native) | Yes | Yes (Apple only) | Yes (Qt, desktop only) | Web/Mobile only | **MVP** | Rust GPU UI via `anomalyco/rune` (covered in Report 03) |
| **Ecosystem** | CLI (`bp`) + Secret Injection (`bp run -- cmd`) | Yes | Yes (`op`) | Yes (`pass-cli`) | No | Yes (`keepassxc-cli`) | Yes | **MVP** (`bp` CRUD/get/gen/send) / **v1** (`bp run`) | `clap` + `inquire` + `arboard` |
| **Ecosystem** | Browser Extension (Autofill + Passkeys + Native Messaging) | Yes | Yes | Yes | Partial (Safari/Chrome) | Yes | Yes | **v1** | Native Messaging host to unlocked BasePass daemon/app |
| **Ecosystem** | OS Autofill & Passkey Provider (iOS, macOS, Android, Windows) | Yes | Yes | Yes | Yes (Apple) | No (desktop Auto-Type) | Yes | **v1** | OS-specific extensions (see §1.3) |
| **Ecosystem** | Built-in SSH Agent & Git Commit Signing | No | Yes | No | No | Yes | No | **v1** | `ssh-key` + `ssh-agent-lib` (Unix socket / Win named pipe) |
| **Ecosystem** | Local-First Offline + LAN P2P Sync (Zero Mandatory Cloud) | No | No | No | No | Partial (offline only) | No | **MVP** | Private Base Iroh QUIC + mDNS + optional Relay / BYO S3 / VD |

---

### 1.3 Cross-Platform Feature Gaps & Platform-Specific Capabilities (5-Platform Hard Requirement)

Every BasePass feature must work across **Linux, macOS, Windows, iOS, and Android**, or have an explicitly documented OS-level constraint and clean fallback. The matrix below flags every platform-specific gap discovered in this research:

| Capability | macOS | iOS | Android | Windows | Linux | Flagged Gaps & Mitigations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Core Vault & Sync (Private Base Rust)** | Full (`OsKeystore` Keychain) | Full (`keystore_ios.rs` `SecItem*`) | Full (`keystore_android.rs` JNI StrongBox/TEE) | Full (`OsKeystore` DPAPI / CredMan) | Full (`OsKeystore` Secret Service D-Bus) | **Linux headless/CLI gap:** D-Bus Secret Service (`gnome-keyring`/`kwallet`) may be absent in SSH/container sessions. Must support master-password-only fallback or `oo7` encrypted file backend when no Secret Service daemon exists. |
| **Biometric Unlock** | Touch ID (`SecAccessControl` + `LAContext`) | Face ID / Touch ID (`SecAccessControl` + `LAContext`) | `BiometricPrompt` + `AndroidKeyStore` (`BIOMETRIC_STRONG`, API 28+) | Windows Hello (`UserConsentVerifier` + TPM/CNG + DPAPI) | **FAILS / NO NATIVE HARDWARE KEYSTORE** | **CRITICAL LINUX GAP:** Linux has no hardware-bound biometric key-release API. Polkit + `fprintd` returns only a boolean PAM approval (vulnerable to local spoofing and cannot protect keys at rest across reboots). BasePass should default to Master Password + FIDO2 `hmac-secret` hardware key on Linux, and optionally offer opt-in Polkit/fprintd session-only unlock with an explicit threat-model warning (never claiming hardware-backed key wrapping). |
| **Passkey Unlock (WebAuthn PRF / `hmac-secret`)** | `ASAuthorizationPlatformPublicKeyCredentialProvider` PRF (macOS 15+) + USB FIDO2 (`ctap-fido2`) | `ASAuthorizationPlatformPublicKeyCredentialProvider` PRF (iOS 18+); **roaming USB/NFC key PRF restricted by iOS APIs** | Android Credential Manager PRF (Android 14+ / Play Services) + USB/NFC | Native `webauthn.dll` (`WebAuthnAuthenticatorGetAssertion` with `hmac-secret` / PRF) on Win 11 | **No platform passkey authenticator**; roaming FIDO2 USB keys (`ctap-fido2` / `webauthn-authenticator-rs`) | **PLATFORM ASYMMETRY:** (1) Linux has no platform passkey provider—only roaming USB FIDO2 keys (`hmac-secret`) work natively. (2) iOS restricts third-party access to roaming security key PRF outside platform flows. (3) macOS < 15 and iOS < 18 lack native PRF APIs. **Mandatory rule:** Enforce Private Base M22 (double-ceremony check + never allow passkey as sole unlock/recovery factor). |
| **System Autofill & Passkey Provider (BasePass as Authenticator)** | `ASCredentialProviderViewController` App Extension (macOS 14+); requires Developer ID / App Store entitlements + App Group | `ASCredentialProviderViewController` App Extension; **strict ~30–120 MB extension RAM ceiling** | `AutofillService` (passwords) + `CredentialProviderService` (passkeys, Android 14+) | Windows 11 Third-Party Passkey Provider plugin API (Win11 24H2+) + Browser Extension for passwords | **NO STANDARD OS AUTOFILL / PASSKEY API** (emerging XDG `credentialsd` only) | **CRITICAL GAPS:** (1) **iOS/macOS App Extension** cannot run a full `rune` GPU UI cleanly and iOS kills extensions exceeding tight memory limits—needs a thin native Swift extension shim calling the Rust core library (and must obey Argon2id mobile 19 MiB budget!). (2) **Android** needs a thin Kotlin `AutofillService` + `CredentialProviderService` shim calling Rust via JNI/UniFFI. (3) **Windows** has no system-wide password autofill for arbitrary Win32 apps (browser extension + optional Win11 passkey provider plugin + quick-copy/auto-type). (4) **Linux** relies on the Browser Extension + optional X11/Wayland auto-type (`xdotool`/`ydotool` caveats under Wayland) and future XDG `credentialsd`. |
| **Clipboard Auto-Clear & Concealed Hints** | `NSPasteboard` + `org.nspasteboard.ConcealedType` + `TransientType` | `UIPasteboard.setItems` with `.localOnly: true` + `.expirationDate` (OS-enforced auto-clear!) | `ClipDescription.EXTRA_IS_SENSITIVE = true` (API 33+); background clear restricted on Android 10+ | `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0` | Wayland/KDE `x-kde-passwordManagerHint = secret`; **Wayland background clipboard clear fails if app loses focus** | **ANDROID & WAYLAND GAPS:** On Android 10+, background apps cannot read/clear the clipboard reliably—rely on `EXTRA_IS_SENSITIVE` and foreground timer/notification clear. On Linux Wayland, clipboard ownership requires holding focus or using `ext-data-control` / `wlr-data-control`; `arboard` needs the `wayland-data-control` feature and graceful fallback if compositor disallows it. |
| **SSH Agent** | Unix domain socket (`~/.basepass/agent.sock`) | **N/A** (iOS sandbox prohibits cross-app Unix sockets; store/export SSH keys only) | **N/A** (Android sandbox; Termux integration only via optional plugin/export) | Windows Named Pipe (`\\.\pipe\openssh-ssh-agent`) | Unix domain socket (`$XDG_RUNTIME_DIR/basepass/agent.sock`) | Desktop-only feature (macOS, Linux, Windows). Mobile stores/views/generates SSH keys and syncs them to desktop where the SSH agent serves them. |
| **CLI (`bp`)** | Full native binary | **N/A** (no user shell) | **N/A** (no standard shell; optional Termux build) | Full native binary | Full native binary | Desktop-only (`macOS`, `Linux`, `Windows`). |
| **FIDO CXP / CXF Import & Export** | `ASCredentialImportManager` (macOS 15.2+) + file import | `ASCredentialImportManager` (iOS 18.2+) | Android Credential Manager CXP APIs (Android 14+ / Play Services) | File-based CXF (OS CXP UI lagging) | File-based CXF (no OS CXP broker) | File-based CXF JSON works on all 5 platforms; native app-to-app CXP handshakes are Apple + Android first. |

---

### 1.4 BasePass Differentiators Enabled by Private Base

Building directly on Private Base gives BasePass four capabilities that existing password managers either cannot offer or must bolt onto centralized servers:

1. **Zero-Server Sends (`share_link`, `LinkMode::View`):** Unlike Bitwarden Send (which stores ciphertexts on Bitwarden's servers), BasePass Sends work peer-to-peer over LAN or the blind Private Base relay (and optionally offline via Virtual Device or BYO S3). The decryption secret stays strictly in the URL `#1...` fragment, manifests are hybrid PQ-signed (`Ed25519 + ML-DSA-65`), passwords are stretched with Argon2id (`64 MiB, t=3, p=1`), and `max_opens` is enforced on human Open clicks without preview-bot burn.
2. **Collaborative Secret Requests (Zero-Knowledge Blind Drop):** None of the six surveyed competitors offer an end-to-end-encrypted "Request a Secret" link where a non-user opens a link in a browser, fills in requested credentials/files, and **only the requester can decrypt the submission**. BasePass achieves this by combining a Private Base collaborative link (`LinkMode::Edit` + `linkBase` web form) with **per-request X-Wing HPKE public-key sealing** (detailed in §2.5).
3. **Post-Quantum Hybrid & Local-First Sovereignty:** Every synced batch, share key wrap, recovery capsule, and Send signature is already protected by **X-Wing (`X25519 + ML-KEM-768`)** and **RFC 10073 composite `Ed25519 + ML-DSA-65`** inside Private Base—future-proofing stored vaults against "harvest now, decrypt later" adversaries, while working completely offline with zero account lock-in.
4. **Synced Column History & Secret Columns Built into the Storage Engine:** Password history and secret redaction are not fragile app-layer afterthoughts—Private Base's `column-history` captures concurrent losing-merge edits across offline devices automatically, and `secret-columns` prevents accidental secret leakage into SQL queries, debug logs, or telemetry.

---

## 2. Vault Cryptography & Key Hierarchy Design

### 2.1 Private Base Cryptographic Foundation (What We Inherit vs. What BasePass Adds)

BasePass must **not** reinvent primitives, envelopes, keystores, or recovery flows that Private Base already implements, audits, and freezes. Auditing `/Users/sky/Develop/BaseDatum/privatebase/Cargo.toml` and `docs/security-audit/crypto-inventory.md` shows Private Base already pins and standardizes the exact modern cryptographic inventory BasePass needs (Rust 1.94, Edition 2024, `unsafe_code = "forbid"` at workspace level):

| Primitive | Private Base Crate & Version | Role Already Provided by Private Base |
| :--- | :--- | :--- |
| Primary AEAD | `chacha20poly1305 0.11.0` (`zeroize`) | `XChaCha20-Poly1305` (256-bit key, 192-bit CSPRNG nonce, 128-bit tag) for SQLite pages (`PBPAGE02`), temp files (`PBTEMP01`), sync envelopes, lock envelopes (`ORCHLK01`), share links |
| Misuse-resistant AEAD | `aes-gcm-siv 0.12.1` | Optional nonce-misuse-resistant envelope AEAD |
| KDF / Hash / MAC | `blake3 1.8.9`, `hkdf 0.13.0`, `sha2 0.11.3`, `hmac 0.13.0` | Domain-separated key derivation (`BLAKE3::derive_key`, `HKDF-SHA256`), keyed hashes, Merkle proofs |
| Password KDF | `argon2 0.6.0` | `Argon2id` v0x13 for app-lock (`64 MiB, t=3, p=1` desktop; `19 MiB, t=4, p=1` mobile), BIP-39 recovery (`19 MiB, t=2, p=1`), share-link passwords (`64 MiB, t=3, p=1`) |
| Post-Quantum Hybrid KEM | `hpke 0.15.3`, `x-wing 0.1.1`, `ml-kem 0.3.8`, `x25519-dalek 3.0.0` | RFC 9180 Base HPKE with `X-Wing` (`X25519 + ML-KEM-768`, suite `0x647a`) for key wrapping and share sealing |
| Post-Quantum Hybrid Sig | `ml-dsa 0.1.3`, `ed25519-dalek 3.0.0` | RFC 10073 strict AND-gate composite signatures (`id-MLDSA65-Ed25519-SHA512`) |
| Recovery Mnemonic | `bip39 3.0.0` | 24-word (256-bit) Recovery Kit + printable deterministic PDF/QR |
| Memory / Constant-Time | `zeroize 1.9.2` (`derive`), `subtle 2.6.1`, `getrandom 0.4.4` | OS CSPRNG, constant-time comparisons, drop zeroization |
| 5-Platform OS Keystore | `encrypted-sqlite` (`keyring 3.6.3`, direct Apple `Security.framework`, Android JNI StrongBox/TEE) | Unified `OsKeystore` across macOS, iOS, Android, Windows, Linux (ordinary + device-bound non-migrating slots) |

#### Two Critical Upstream Findings From Inspecting Private Base Source Code

> [!CAUTION]
> **Finding 1 — Rust `privatebase` Facade Lock Does NOT Evict Keys (Must Use `VaultedDatabase`):**
> Inspecting `crates/sync-engine/src/app_lock/vault.rs` and `website/docs/guides/app-lock-and-unlock.md` reveals that **real key eviction** (closing SQLite, calling `SyncedDatabase::seal()`, zeroizing `LocalDbKey` and wire `DataKey`s from RAM, and removing the raw key from the OS keystore) is implemented in **`sync_engine::VaultedDatabase`** (used by `ffi-bindings` for Swift/Kotlin/Node/etc.), whereas the high-level Rust quickstart crate `privatebase` currently implements lock only as an **API gate (`E7200`)** leaving SQLite open and keys in RAM/keystore.
> **Requirement for BasePass:** BasePass MUST open every vault via **`sync_engine::VaultedDatabase`** (or promote `VaultedDatabase` into the `privatebase` Rust facade first) with `LockScope::WholeDatabase` and `LockedSyncMode::Stop` (or `ReceiveAndPark`), never the API-gate-only wrapper.

> [!WARNING]
> **Finding 2 — Multi-Vault RAM Isolation (`known-gaps.md` #7):**
> Private Base's security audit (`docs/security-audit/known-gaps.md` §1 #7) flags an open gap where `InMemoryKeyRing` (`crates/sync-engine/src/engine_traits.rs`) retains raw account-level `data_keys` rather than only pre-derived per-DB wire keys. If BasePass opens multiple vaults under the same account (e.g., Personal + Work) with independent lock states, an unlocked sibling's RAM could derive a locked sibling's wire `DataKey`.
> **Mitigation for BasePass:** (a) Use Private Base's `LockGroup` to lock all vaults belonging to the same account atomically on timeout/manual lock, and (b) track fixing Known Gap #7 upstream before supporting mixed locked/unlocked multi-vault sessions.

---

### 2.2 Complete Key Hierarchy (Account Root, Vault/DB Keys, Per-Item Keys, Attachments, Sends & Requests)

BasePass reuses Private Base's Account + Database + Unlock Envelope key hierarchy wholesale and adds **two minimal, domain-separated application layers**: (1) **Per-Item Keys (`ItemKey`)** wrapped under a per-vault `VaultItemKey` for row-swap protection and least-privilege secret decryption, and (2) **Per-Request X-Wing HPKE Keypairs** for zero-knowledge Collaborative Secret Requests.

```text
================================================================================
LAYER 1 — ACCOUNT RECOVERY & MULTI-DEVICE SYNC (Inherited from Private Base)
================================================================================
Recovery Factors:
  [24-word BIP-39 Recovery Kit] --(Argon2id 19MiB,t=2,p=1 + HKDF-SHA256)--> FactorKeyPair (X-Wing + Hybrid Sig)
  [Passkey PRF (M22)]           --(HKDF-SHA256, double-ceremony verified)--> FactorKeyPair
  [FIDO2 hmac-secret key]       --(HKDF-SHA256)----------------------------> FactorKeyPair
  [PlatformKey (Restore-Only)]  --(iCloud Keychain / Android Block Store)--> FactorKeyPair (RestoreOnly rank)
        |
        v (HPKE X-Wing wrap in SharedRecoveryVault / <db>.privatebase-recovery)
AccountRootPayload (never persisted plaintext on disk):
  |-- RootSecret (256-bit) ---------> HKDF-SHA256 -> wraps historical DataKey_g
  |-- StorageId (256-bit) ----------> Opaque VD account ID
  |-- DatabaseNamingKey (256-bit) --> BLAKE3 -> per-vault DatabaseId
  |-- DiscoverySecret (256-bit) ----> BLAKE3 -> rotating LAN/Relay DiscoveryId
  |-- chunk_id_key (256-bit) -------> BLAKE3 -> per-vault ChunkIdKey (attachments)
  +-- DataKey_g (random 256-bit) ---> HPKE X-Wing wrapped to each active DeviceKeyPair
        +-- per-vault DataKey = BLAKE3("privatebase.v1.database-data-key", DataKey_g || db_id)
              (encrypts all synced SQLite batches, snapshots, and BlobRef attachment chunks)

================================================================================
LAYER 2 — LOCAL VAULT LOCK & MULTI-METHOD UNLOCK (Inherited: ORCHLK01 + VaultedDatabase)
================================================================================
OS Keystore Binding Secret: os_binding_secret = OsKeystore("<key_slot>.unlock-bind") (256-bit)
  (Device-bound on iOS/Android/macOS/Windows; Secret Service on Linux)

Multi-Slot Unlock Envelope (<vault>.privatebase-lock, magic ORCHLK01 v1):
  Slot 1 (Password):  Argon2id(master_pw, salt, 64MiB/t=3 desktop | 19MiB/t=4 mobile)
                      -> slot_kek = BLAKE3("privatebase.v1.unlock.slot-kek", os_bind || pw_hash || 0x01)
  Slot 2 (Biometric): Platform BiometricProvider releases 32B secret after Touch ID / Face ID /
                      Android BiometricPrompt (StrongBox/TEE) / Windows Hello
                      -> slot_kek = BLAKE3("privatebase.v1.unlock.slot-kek", os_bind || bio_sec || 0x02)
  Slot 3+ (KeyGates): Passkey PRF (KeyGateKind::PasskeyPrf) / FIDO2 hmac-secret (Custom)
                      -> slot_kek = BLAKE3("privatebase.v1.unlock.slot-kek", os_bind || gate_sec || 0x03)
        |
        v (each slot independently XChaCha20-Poly1305 wraps the SAME random 256-bit UBK)
UnlockBundleKey (UBK, random 256-bit)
  |-- XChaCha20-Poly1305 seals UnlockPayloadV1 { LocalDbKey (256b), AccountCredentials JSON }
  +-- LocalDbKey (random 256-bit per local vault DB file):
        |-- BLAKE3("privatebase.v2.vfs.page-aead", file_salt) -> PBPAGE02 SQLite page AEAD
        +-- BLAKE3("privatebase.v2.vfs.temp-chunk-aead", ...) -> PBTEMP01 temp-file AEAD

================================================================================
LAYER 3 — BASEPASS VAULT & PER-ITEM CRYPTOGRAPHY (Added by BasePass Core)
================================================================================
Inside each Vault DB (personal vault DB OR cross-account Private Base shared vault DB):
  VaultItemKey (random 256-bit, stored in `vault_meta` as a Private Base Secret Column;
                automatically synced to own devices or shared vault members via share DataKey)
        |
        |-- Per-Item Key: random 256-bit ItemKey generated per vault item
        |     |-- wrapped_item_key = XChaCha20-Poly1305(
        |     |       key   = BLAKE3("basepass.v1.item-key-wrap", VaultItemKey || vault_id),
        |     |       nonce = random 192-bit,
        |     |       msg   = ItemKey,
        |     |       aad   = "basepass.v1.item-key-aad" || vault_id || item_id || key_ver)
        |     |-- encrypted_payload = XChaCha20-Poly1305(
        |     |       key   = BLAKE3("basepass.v1.item-payload", ItemKey),
        |     |       nonce = random 192-bit,
        |     |       msg   = postcard(ItemSecretPayload), // password, TOTP seed, passkey privkey, SSH privkey, notes, CVV
        |     |       aad   = "basepass.v1.item-payload-aad" || vault_id || item_id || item_type || rev)
        |     +-- attachment_key = BLAKE3("basepass.v1.item-attachment", ItemKey || attachment_id)
        |           (optional extra layer over Private Base BlobRef, or direct BlobRef E2EE)
        |
        +-- Collaborative Secret Request Keypair (per request):
              (req_pk, req_sk) = sealed_envelope::generate_wrapping_key() (X-Wing KEM)
              req_sk sealed inside requester's vault item (`encrypted_payload`)
              req_pk published in signed request manifest -> respondent seals secrets with X-Wing HPKE
```

---

### 2.3 Multi-Method Vault Unlock (`KeyGate` Slots on `.privatebase-lock` / `ORCHLK01`)

Because Private Base's `UnlockEnvelopeV1` already wraps one random 256-bit `UnlockBundleKey` (`UBK`) across `password_slot`, `biometric_slot`, and `extra_gates: Vec<CustomUnlockSlot>`, **enrolling, unlocking, or revoking any unlock method never requires re-encrypting the SQLite database or any vault items**. Adding or changing a master password only re-wraps `UBK` in `password_slot` (and rotates `UBK` + re-wraps all active slots if an unlock credential is suspected compromised).

#### 1. Master Password (Argon2id)
- **Algorithm:** `Argon2id` v0x13 (`argon2 0.6.0`), 16-byte CSPRNG salt, 32-byte output.
- **Parameters (aligned with Private Base frozen constants & OWASP Password Storage Cheat Sheet):**
  - **Desktop (macOS, Windows, Linux):** `m = 65,536 KiB (64 MiB)`, `t = 3`, `p = 1` (~150–300 ms on modern CPUs).
  - **Mobile & iOS Autofill Extension (iOS, Android):** `m = 19,456 KiB (19 MiB)`, `t = 4`, `p = 1` — **critical on iOS**, where Credential Provider App Extensions can be jetsam-killed by iOS if memory spikes past ~30–50 MiB!
  - **Hard verification bounds enforced by Private Base:** floor `m >= 19 MiB, t >= 2`; cap `m <= 1 GiB, t <= 32, p <= 16`.
- **Two-factor local binding:** The Argon2id output is combined with `os_binding_secret` from `OsKeystore` (`<key_slot>.unlock-bind`), so stealing `.privatebase-lock` + `.sqlite` from disk without the device keystore is insufficient even for offline guessing.
- **Rate limiting:** Persisted exponential backoff (`0, 0, 0, 1s, 2s, 5s, 15s, 30s, 60s, 300s` -> `E7203`).
- **Master password change:** `LockController::change_master_password` re-wraps `UBK` in-place (instant). On suspected master password compromise, BasePass rotates `UBK` and re-wraps all local slots; since the local master password is a local gate (not the synced account `RootSecret`), no wire re-encryption of synced items is needed unless the user also rotates account keys via their Recovery Kit.

#### 2. Passkey Unlock via WebAuthn PRF Extension (and FIDO2 `hmac-secret`)
- **Dual role in BasePass:** A passkey (or FIDO2 security key) can serve as:
  1. **Local Vault Unlock Gate (`KeyGateKind::PasskeyPrf` in `extra_gates`):** Evaluates PRF with deterministic salt `BLAKE3("basepass.v1.unlock.prf-salt" || storage_id || database_id || gate_id)` to yield a 32-byte `prf_output`, combined with `os_binding_secret` to unwrap `UBK`.
  2. **Account Recovery Factor (`FactorKind::PasskeyPrf` / `FactorKind::Fido2HmacSecret`):** Enrolls in Private Base's membership log to unwrap `AccountRootPayload` on a brand-new device.
- **Mandatory Private Base M22 Safeguards (Finding K3):** WebAuthn PRF output reproducibility varies across OS/browser/authenticator updates. BasePass MUST enforce all four M22 rules already built into `device-keys/src/passkey_factor.rs`:
  1. **Double independent ceremony at enrollment (`enrol_passkey_factor`):** Two separate PRF assertions must produce identical, non-zero 32-byte outputs (`E2006` on mismatch).
  2. **Never the sole factor (`E2007`):** Passkey PRF can only be enrolled when a non-passkey companion factor (Master Password locally; 24-word Recovery Kit or FIDO2 hardware key for account recovery) exists, and removing the last non-passkey factor is forbidden.
  3. **Authenticator metadata recorded (`PasskeyFactorMetadata`):** Model, OS, AAGUID, enrollment timestamp.
  4. **Periodic 90-day recovery self-test (`maybe_run_periodic_recovery_test`):** Silently verifies the passkey still reproduces the expected key before a real emergency occurs.
- **Platform reality check (5 OSes):**
  - **macOS 15+ / iOS 18+:** Native `ASAuthorizationPlatformPublicKeyCredentialProvider` with `ASAuthorizationPublicKeyCredentialPRFAssertionInput` (iCloud Keychain passkeys). *Gap:* macOS < 15 and iOS < 18 lack native PRF APIs; iOS restricts third-party access to roaming USB/NFC security key PRF.
  - **Android 14+:** Android `CredentialManager` with PRF extension (`prf` JSON in `GetPublicKeyCredentialOption`), supporting both Google Password Manager passkeys and USB/NFC security keys.
  - **Windows 11:** Native `webauthn.dll` (`WebAuthnAuthenticatorGetAssertion` with `WEBAUTHN_EXTENSION_IDENTIFIER_HMAC_SECRET` / PRF), supporting both Windows Hello TPM credentials and USB FIDO2 keys.
  - **Linux:** **No native platform passkey authenticator.** Supported via **roaming FIDO2/CTAP2.1 USB security keys** using the `hmac-secret` extension (`ctap-fido2` / `webauthn-authenticator-rs` over HID). Document clearly to Linux users that "Passkey Unlock" on Linux means a FIDO2 hardware key (e.g., YubiKey 5, Nitrokey 3, SoloKeys).

#### 3. Platform Biometrics (Face ID / Touch ID / Android BiometricPrompt / Windows Hello / Linux)
BasePass implements Private Base's `BiometricProvider` trait (`crates/device-keys/src/biometric.rs`) in Rust (or via thin platform shims for mobile/Apple/Windows) so the 32-byte `bio_secret` is **hardware-gated and never released without OS biometric verification**:
- **macOS (Touch ID):** Apple Keychain Data Protection item (`kSecClassGenericPassword`, `kSecUseDataProtectionKeychain = true`, `kSecAttrSynchronizable = false`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) guarded by `SecAccessControlCreateWithFlags(..., .biometryCurrentSet)` (or `.userPresence` if device-passcode fallback is enabled) + `LAContext`. Requires a signed app bundle with Keychain Access Group entitlement (unsigned dev binaries fail with `-34018` `errSecMissingEntitlement`—must handle cleanly in dev/CLI!).
- **iOS (Face ID / Touch ID):** Identical `SecAccessControl` + `LAContext` Keychain item (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.biometryCurrentSet`). Automatically invalidates if a new face/finger is enrolled on the device, forcing Master Password re-verification. Shared with the iOS Autofill Credential Provider Extension via **Keychain Access Group** (`$(AppIdentifierPrefix)io.basepass.vault`).
- **Android (Fingerprint / Face — Class 3 `BIOMETRIC_STRONG`):** `BiometricPrompt` (API 28+) bound to a `CryptoObject` wrapping an `AndroidKeyStore` AES-256-GCM key created with `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, `setIsStrongBoxBacked(true)` (fallback to TEE), sealing the 32-byte `bio_secret` (exact pattern already proven in Private Base's `AndroidBiometricProvider.kt`).
- **Windows (Windows Hello):** `UserConsentVerifier` + Windows CNG TPM key (`Microsoft Platform Crypto Provider`) + DPAPI (`CryptProtectData`), or Windows `KeyCredentialManager` (`Windows.Security.Credentials.KeyCredentialManager`) where a hardware-backed RSA key signs a fixed slot challenge to derive/unseal the secret only after Windows Hello verification. *(Note: `UserConsentVerifier` + DPAPI alone is weaker than a TPM-gated signing key because a same-user malware process could call `CryptUnprotectData` without triggering `UserConsentVerifier`; using `KeyCredentialManager` / CNG `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` is strictly stronger and recommended for BasePass!)*
- **Linux (FLAGGED GAP):** Linux has **no hardware-backed biometric keystore**. Private Base's `UnsupportedBiometricProvider` returns `E7204` (`BiometricUnavailable`). While 1Password offers a Polkit + PAM + `fprintd` prompt on Linux, Polkit only returns a boolean approval to userspace and cannot hardware-gate a decryption key at rest (and breaks inside strict Flatpak sandboxes). **Recommendation:** Default Linux to **Master Password + FIDO2 `hmac-secret` hardware key** (hardware-backed!). Optionally offer an explicit opt-in "Quick Session Unlock via System Authentication (Polkit / Fingerprint)" in v1 that keeps `UBK` in an OS-locked memory-only session helper (never persisting across reboot) with an honest security disclosure.

#### 4. Recovery Key / Recovery Kit
BasePass directly adopts Private Base's **24-word BIP-39 Recovery Kit** (`account-recovery.md`):
- Automatically generated at vault creation (`create_recoverable_account`), sealed temporarily in `<db>.privatebase-kit-pending` (excluded from OS backups) until the user passes the 3-word confirmation check (`confirm_kit`), then permanently wiped from disk.
- Exportable as a deterministic **printable PDF with QR code** (`privatebase-kit:v1:<24-words>`) via Private Base's built-in `kit_render.rs` — directly matching 1Password's Emergency Kit UX!
- Paired with Private Base's restore-only **Platform Key** (synchronizable iCloud Keychain item on Apple; E2EE Android Block Store on Android when `isEndToEndEncryptionAvailable() == true`; off on desktop/Linux) so losing a single phone allows zero-friction restore while capping blast radius (`FactorRank::RestoreOnly` cannot remove devices or factors).
- **Forgotten Master Password recovery:** Uses Private Base's `db.recovery.reset_lock(kit)` offline via `<db>.privatebase-recovery` capsule to unwrap `LocalDbKey`, reset the local master password gate, and preserve all vault data in place.

---

### 2.4 Per-Item Encryption, Searchability & Secret Columns Interplay

A password manager needs fast local search (type-ahead search by title, domain, username, tags, and instant URI lookup for autofill) **without** keeping every password and private key in plaintext inside SQLite tables or UI view-models.

BasePass achieves both by combining Private Base's **encrypted SQLite (`PBPAGE02`)**, **Secret Columns (`privatebase_secret_decls`)**, **Column History (`privatebase_col_history`)**, and **Per-Item Keys (`ItemKey`)**:

1. **Vault schema split (Indexed Metadata vs. Per-Item Ciphertext):**
   - `vault_meta`: holds `vault_id`, `vault_name`, and `vault_item_key` (random 256-bit key declared as a **Private Base Secret Column**, so plain SQL `SELECT` returns opaque redacted tokens and logs/debug can never print it).
   - `items` table:
     - **Indexed metadata columns** (encrypted on disk via `PBPAGE02` and on the wire via per-DB `DataKey`, queryable via SQLite/FTS5 only while unlocked): `item_id` (UUIDv7), `item_type` (`login`, `note`, `card`, `identity`, `ssh_key`, `api_key`, `passkey`), `title`, `subtitle` (e.g., username or card last-4 — never passwords), `folder_id`, `favorite`, `tags_json`, `primary_domain` (eTLD+1 for instant autofill lookup), `uris_json`, `created_at_ms`, `updated_at_ms`, `deleted_at_ms`, `key_version`, `rev`.
     - **Per-item secret columns:** `wrapped_item_key` (XChaCha20-Poly1305 wrapped 256-bit `ItemKey` with AAD `vault_id || item_id || key_version`), `encrypted_payload` (XChaCha20-Poly1305 encrypted `postcard(ItemSecretPayload)` with AAD `vault_id || item_id || item_type || rev`, declared with Private Base **Column History** `max_versions = 50` so every password/item edit automatically retains synced version history and preserves concurrent offline merge losers!).
   - `item_attachments` table: `attachment_id`, `item_id`, `filename`, `mime_type`, `size_bytes`, `blob_ref` (Private Base `BlobRef`, chunked E2EE via `blob-chunks`), `wrapped_file_key` (optional per-attachment key wrapped under `ItemKey` so attachment blobs are cryptographically bound to the owning item).
2. **Why per-item keys matter in BasePass:**
   - **Prevents ciphertext swapping:** Even if an adversary with write access to a shared vault or a compromised sync peer tries to transplant `encrypted_payload` from Item A into Item B (or replay an older revision's payload onto a newer row), AAD verification (`vault_id || item_id || item_type || rev`) fails closed.
   - **Least-privilege memory footprint:** Listing 5,000 items or running URI autofill matching touches **zero** `ItemKey`s and decrypts **zero** passwords, TOTP seeds, or passkey private keys. Only the single selected item's `ItemKey` is unwrapped into a `Zeroizing<[u8; 32]>` / `SecretBox` on demand.
   - **Shared vaults compatibility:** In a cross-account shared vault (Private Base `shares-v1` + `roles-v1`), `vault_item_key` lives inside that shared database's `vault_meta` table (encrypted under the share's epoch `DataKey`). When a member is removed or demoted, Private Base rotates the share epoch `DataKey`; BasePass can additionally rotate `vault_item_key` for new/updated items.
   - **Important Private Base Send caveat:** Because Private Base's `share_link` automatically **withholds** any column registered in `privatebase_secret_decls` (`contract-share-links.md` §3.5), BasePass **must NOT** point `share_link` directly at an item's withheld secret column. Instead, creating a Send writes a dedicated row into the `sends` table (using non-withheld columns, since `link-core` re-encrypts the Send bundle under `LinkKeys` derived from the URL `#1...` secret `S` and optional Argon2id password!).

---

### 2.5 Private Base Sends & Collaborative Secret-Request Links Cryptography

#### A. Sends (One-Way Ephemeral Secret / File Sharing)
BasePass Sends map 1:1 onto **Private Base Share Links** (`crates/link-core`, `sync_engine::links`, `LinkMode::View`):
- **Target:** A row in `basepass_sends` (containing title, text/JSON credential snapshot, optional `BlobRef` file attachment, deletion policy) with `live: false` (immutable snapshot) or `live: true` (updatable until revoked/expired).
- **Cryptography (inherited unchanged from `link-core`):**
  - Random 32-byte `LinkSecret` `S` placed **only** in the URL fragment (`https://send.basepass.app/#1<base64url(postcard(LinkFragmentV1))>`). Never sent in HTTP requests, `Referer` (`Referrer-Policy: no-referrer`), or server logs.
  - Optional password (`LinkPassword::Generate` = 5 BIP-39 words / 55 bits, or custom `>= 10` chars) stretched with `Argon2id(64 MiB, t=3, p=1, salt = "privatebase.v1.link.pw" || locator)` and folded into `K_read`, `K_fetch`, `K_join`.
  - Manifest signed with per-link hybrid PQ key (`Ed25519 + ML-DSA-65`); 16-byte `link_fpr` pinned in fragment. Chunks (262,140 B plaintext padded to 256 KiB bucket) sealed with `XChaCha20-Poly1305`.
  - **Enforceable `max_opens` constraint (`E7805`):** Private Base refuses `max_opens` when an offline store copy (S3/VD) is enabled because a static bucket cannot count opens. **BasePass UX rule:** When a user sets "Max Views = 1 (burn after reading)", BasePass sets `reach: LinkReach::Devices` (served live from any of the user's online devices via LAN/Relay) and explains clearly that one of the sender's devices must be online for the recipient to open it; when "Offline availability (Anytime)" is chosen, `max_opens` is disabled and expiry + optional password + manual revoke protect the Send.

#### B. Collaborative Secret Requests (Zero-Knowledge Blind Drop — BasePass Showcase Feature)
**Requirement:** *"Requests for sensitive data via Private Base collaborative share links (a requester creates a link, the other person fills in secrets, only the requester can decrypt)."*

Why plain `LinkMode::Edit` alone is **NOT** sufficient: In a standard Private Base `LinkMode::Edit` share, every joined member receives the share's epoch `DataKey` and can read all rows in that share; moreover, anyone who later intercepts the link URL `#1...` fragment holds `S` and could join or read shared content.

**BasePass Cryptographic Construction (Collaborative Link + Per-Request X-Wing HPKE Blind Drop):**
1. **Request Creation (Requester's BasePass Vault):**
   - Generate a fresh random `request_id: [u8; 16]` and a dedicated per-request **X-Wing PQ-hybrid KEM keypair** `(req_pk, req_sk) = sealed_envelope::generate_wrapping_key()`.
   - Store `req_sk` **only** inside the requester's local BasePass vault (sealed under an `ItemKey` in the `secret_requests` table—never placed in the shared table or link!).
   - Create a row in a synced `secret_request_prompts` table containing: `request_id`, `title`, `instructions`, `requested_fields_schema` (e.g., `["API Key", "Client Secret", "Certificate File"]`), `req_pk` (1,216-byte X-Wing public key), `expires_at_ms`, `max_submissions` (default `1`).
   - Create a Private Base collaborative share link over that request's row/sub-table (`LinkMode::Edit`, `allow_join: true`, `linkBase: "https://request.basepass.app/"`, optional `LinkPassword`, expiry, `reach: Auto` or `Devices`). Because the link manifest is **hybrid PQ-signed (`Ed25519 + ML-DSA-65`)** and its 16-byte `link_fpr` is pinned in the URL `#1...` fragment, **`req_pk` is cryptographically authenticated to the requester**—no relay, store, or network MITM can substitute a rogue public key!
2. **Secret Submission (Respondent in Browser Web App or BasePass App):**
   - Respondent opens `https://request.basepass.app/#1...` (static SRI-pinned WASM web app using `link-web` + `privatebase-wasm` or native BasePass app).
   - App verifies the link manifest signature against `fragment.link_fpr`, displays the requester's prompt and requested fields, and joins the request's collaborative share (or posts the sealed submission via the collaborative share's `responses` table / relay).
   - When the respondent submits `(secret_fields_json, optional_file_bytes)`:
     - Generate random `submission_id: [u8; 16]` and random 256-bit `sub_key`.
     - Encrypt payload (and any attached files in chunks) under `sub_key` with `XChaCha20-Poly1305` and AAD `b"basepass.v1.secret-request.payload" || request_id || submission_id`.
     - Wrap `sub_key` to the authenticated `req_pk` using **`sealed_envelope::wrap_key(&req_pk, &sub_key, &wrap_aad)` (X-Wing HPKE, suite `0x647a`)**, where `wrap_aad = b"basepass.v1.secret-request.wrap" || request_id || link_locator || submission_id`.
     - Write `(submission_id, request_id, hpke_wrapped_sub_key, encrypted_payload, submitted_at_ms)` into the collaborative `secret_request_responses` table (with Private Base `roles-v1` `writers: author` so a respondent cannot overwrite/delete another respondent's submission), and immediately zeroize plaintext from browser/app RAM.
3. **Decryption & Ingestion (Requester Only):**
   - Requester's BasePass device syncs the response row, unwraps `sub_key` using `req_sk` (from their unlocked vault), decrypts the submission, prompts the requester to save it as a normal BasePass vault item (Login, API Credential, Note, Attachment), and optionally **auto-revokes** the share link (`revoke_link`, revoking joined members and deleting store copies).
4. **Cryptographic Guarantees Achieved:**
   - **Only the requester can decrypt:** Holding the link URL (`S`), compromising the relay/VD/S3 store, or even being a second respondent who joined the same collaborative link yields **zero ability** to decrypt any submitted response (X-Wing HPKE is one-way public-key encryption; `req_sk` never leaves the requester's vault).
   - **Post-quantum secure:** Protected against harvest-now-decrypt-later by X-Wing (`X25519 + ML-KEM-768`).
   - **Authenticated public key:** `req_pk` is bound to the requester's hybrid-signed manifest pinned by `link_fpr` in the URL fragment.
   - **Honest threat-model note (same as Private Base `contract-share-links.md` §1.5):** If the respondent uses the hosted web app (`request.basepass.app`), they must trust the web host serving the static JS/WASM bundle (mitigated by static versioned builds, strict CSP, SRI, open-source reproducible builds, self-hosting option, and native BasePass app opening links directly without web JS).

---

### 2.6 Memory Safety, Auto-Lock, Locked-Sync Mode & Threat Model

- **Zeroization & Redaction:** Every sensitive type in BasePass (`MasterPassword`, `ItemKey`, `VaultItemKey`, `TotpSecret`, `PasskeyPrivateKey`, `SshPrivateKey`, `RequestSecretKey`) MUST wrap bytes in `secrecy::SecretBox<T>` / `SecretString` (backed by `zeroize::ZeroizeOnDrop`) so `Debug`/`Display`/serialization never leak secrets and RAM is overwritten on drop.
- **Process Hardening (Desktop):**
  - Disable core dumps (`setrlimit(RLIMIT_CORE, 0)` on Unix; `SetErrorMode` / WER dump exclusion on Windows) and `PR_SET_DUMPABLE = 0` on Linux (`PT_DENY_ATTACH` on macOS release builds).
  - Lock small key pages in RAM (`mlock` on Unix / `VirtualLock` on Windows) where OS `RLIMIT_MEMLOCK` allows, with graceful fallback if unprivileged.
- **Auto-Lock Defaults:** BasePass configures `VaultedDatabase` with a tailored `LockConfig` (default: `LockScope::WholeDatabase`, `idle_timeout = 15 min` desktop / `5 min` mobile, `lock_on_screen_lock = true`, `lock_on_system_sleep = true`, `lock_on_background = true` on mobile, `in_flight_drain_timeout = 2 s`).
- **Locked-Sync Mode Choice:**
  - **Default: `LockedSyncMode::Stop`** (zero decryption keys, zero SQLite connection, zero network activity while locked).
  - **Opt-in: `LockedSyncMode::ReceiveAndPark`** (great for mobile/desktop instant-fresh vaults: still **zero `LocalDbKey` and zero `DataKey`s in RAM**, uses a delegated fetch-only `ParkFetchKeyPair` to spool encrypted sync batches into `<db>.privatebase-parked/` and applies them immediately on unlock).
  - **Never expose `LockedSyncMode::FullSync` as default** (keeps live decryption keys in RAM while locked—only acceptable if explicitly enabled for a headless/non-sensitive mode, and discouraged for BasePass).

---

### 2.7 Five-Platform Cryptography & OS Security Matrix (Flagging Every Gap)

| Security Layer | macOS | iOS | Android | Windows | Linux | Flagged Gaps / Risks |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **OS Keystore (`os_binding_secret`)** | Data Protection Keychain (`...ThisDeviceOnly` + `gethostuuid`) | `Security.framework` (`...ThisDeviceOnly`, Secure Enclave UID) | `AndroidKeyStore` StrongBox (fallback TEE) AES-256-GCM | DPAPI / `CredWriteW` (`CRED_PERSIST_LOCAL_MACHINE`) | Secret Service D-Bus (`gnome-keyring` / `kwallet`) + `/etc/machine-id` | **macOS dev/CLI:** Data Protection Keychain requires code-signing entitlement (falls back to login keychain in unsigned dev builds). **Linux headless:** Fails if no D-Bus Secret Service running—needs graceful password-only or `oo7` file-store fallback. |
| **Argon2id Unlock Budget** | `64 MiB, t=3, p=1` | **`19 MiB, t=4, p=1`** (mandatory for Autofill Extension RAM cap) | `19 MiB, t=4, p=1` (low-RAM devices) / `64 MiB` flagship | `64 MiB, t=3, p=1` | `64 MiB, t=3, p=1` | **iOS Jetsam Risk:** Running `64 MiB` Argon2id inside an iOS `ASCredentialProviderViewController` extension risks immediate OS termination; `19 MiB, t=4` is mandatory on iOS. |
| **Biometric Key Gate** | Touch ID (`SecAccessControl .biometryCurrentSet` + `LAContext`) | Face ID / Touch ID (`SecAccessControl .biometryCurrentSet` + `LAContext`) | `BiometricPrompt` + `AndroidKeyStore` (`BIOMETRIC_STRONG`, `setInvalidatedByBiometricEnrollment(true)`) | Windows Hello (`KeyCredentialManager` / CNG TPM + `UserConsentVerifier`) | **NO HARDWARE BIOMETRIC KEYSTORE** | **CRITICAL LINUX GAP:** No hardware-bound biometric release. Default to Master Password + FIDO2 `hmac-secret`; Polkit/`fprintd` is optional session-only convenience with explicit security warning. **Windows note:** Prefer `KeyCredentialManager` over bare `UserConsentVerifier` + DPAPI to prevent same-user malware bypassing the consent prompt. |
| **Passkey Unlock (PRF / `hmac-secret`)** | macOS 15+ `AuthenticationServices` PRF + USB FIDO2 (`ctap-fido2`) | iOS 18+ `AuthenticationServices` PRF; **roaming USB/NFC PRF restricted** | Android 14+ Credential Manager PRF (platform + USB/NFC) | Win 11 `webauthn.dll` (Windows Hello + USB FIDO2) | **Roaming USB FIDO2 only** (`ctap-fido2` / `webauthn-authenticator-rs`) | **OLDER OS & LINUX GAP:** macOS < 15, iOS < 18, Android < 14, and Linux platform passkeys lack native PRF. Always enforce M22 (double-ceremony + companion non-passkey factor). |
| **Restore-Only Platform Key** | iCloud Keychain (`kSecAttrSynchronizable = true`) | iCloud Keychain (`kSecAttrSynchronizable = true`) | Android Block Store (ONLY if `isEndToEndEncryptionAvailable()`) | None (Recovery Kit + multi-device) | None (Recovery Kit + multi-device) | **Android E2EE check:** Older/unconfigured Android devices without screen lock return `NotEndToEndEncrypted`; Private Base correctly refuses to upload the key. |
| **OS Backup Exclusion** | Exclude `.privatebase-lock`, `.privatebase-account.json`, `.privatebase-kit-pending` | `URLResourceValues.isExcludedFromBackup = true` | **Host app MUST ship `dataExtractionRules` + `fullBackupContent` XML** | N/A | N/A | **ANDROID PACKAGING REQUIREMENT:** Per `account-recovery.md` §3.5, Android Auto Backup uploads excluded sidecars unless the BasePass Android APK declares the exact XML exclusion rules! |
| **Memory & Dump Protection** | `RLIMIT_CORE = 0`, `PT_DENY_ATTACH`, `mlock` | App sandbox + iOS Data Protection | App sandbox + `FLAG_SECURE` (prevent screenshots/recents!) | `SetErrorMode`, `VirtualLock`, WER dump opt-out | `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`, `mlock` | **Android/iOS UI privacy:** Must set `FLAG_SECURE` on Android and blur/cover snapshot view in `applicationWillResignActive` on iOS so unlocked vaults never leak into OS app-switcher thumbnails! |

---

## 3. Rust Crate & Library Recommendations

Following the owner's rule (**use mature, maintained existing libraries; align with Private Base's pinned versions; recommend ONE choice per need**), every recommendation below is checked for **license compatibility** (MIT / Apache-2.0 / Zlib / CC0; MPL-2.0 explicitly flagged where used, matching Private Base's existing file-level copyleft policy for `uniffi`/`webauthn-rs`/`prio`), **maintenance status**, and **5-platform compatibility (Linux, macOS, Windows, iOS, Android)**.

---

### 3.1 Core Cryptography (KDF, AEAD, Key Derivation, Zeroization, Secrecy)

- **Password KDF — `argon2` (`0.6.0`, MIT OR Apache-2.0, RustCrypto, Actively Maintained):**
  - *Why:* Already pinned in Private Base's workspace (`Cargo.toml:247`) and audited in `device-keys/src/unlock_kdf.rs`. Pure Rust, `no_std`-friendly, builds cleanly on all 5 platforms + `wasm32`. Note: Keep `[profile.dev.package.argon2] opt-level = 2` (as Private Base does) so debug unlocks don't take 5+ seconds.
- **AEAD — `chacha20poly1305` (`0.11.0`, `features = ["zeroize"]`, MIT OR Apache-2.0, RustCrypto, Actively Maintained):**
  - *Why:* Already Private Base's primary AEAD (`XChaCha20-Poly1305`, 192-bit random nonces eliminating nonce-collision risk on multi-device/offline vaults, constant-time on ARM mobile devices without AES-NI). Use `XChaCha20-Poly1305` uniformly for per-item `ItemKey` wrapping and `ItemSecretPayload` encryption. *(Note: `aes-gcm 0.11.1` and `aes-gcm-siv 0.12.1` are also already in Private Base if needed for interop with KDBX/CXP/hardware keystores.)*
- **KDF / Hashing — `blake3` (`1.8.9`, CC0-1.0 OR Apache-2.0) & `hkdf` (`0.13.0`) + `sha2` (`0.11.3`) (MIT OR Apache-2.0):**
  - *Why:* Already pinned in Private Base. Use `blake3::derive_key` for domain-separated subkeys (`basepass.v1.*`) matching Private Base's exact idiom.
- **PQ-Hybrid Key Wrapping & Signing — `sealed-envelope` (Private Base workspace crate, MIT OR Apache-2.0):**
  - *Why:* Reuse Private Base's audited `X-Wing` HPKE (`hpke 0.15.3`, `x-wing 0.1.1`, `ml-kem 0.3.8`, `x25519-dalek 3.0.0`) and RFC 10073 composite signatures (`ml-dsa 0.1.3`, `ed25519-dalek 3.0.0`) directly for Collaborative Secret Requests and Sends—zero duplicated PQ plumbing.
- **Memory Zeroization & Type-Level Secret Hygiene — `zeroize` (`1.9.2`, `derive`, MIT OR Apache-2.0) + `secrecy` (`0.10.3`, MIT OR Apache-2.0, RustCrypto/iqlusion, Actively Maintained):**
  - *Why:* `zeroize` is already pinned in Private Base; adding `secrecy 0.10.3` (thin wrapper over `zeroize`) gives BasePass `SecretBox<T>` and `SecretString` so passwords, TOTP secrets, passkey private keys, and SSH keys require explicit `.expose_secret()` calls, never print in `Debug`/`Display`, and refuse accidental `Serialize` without explicit opt-in.

---

### 3.2 TOTP / HOTP Authenticator & Passkey Authenticator Storage

- **TOTP / HOTP — `totp-rs` (`6.0.0`, MIT, Actively Maintained):**
  - *Why:* The standard, battle-tested Rust TOTP/HOTP library supporting RFC 6238 (TOTP), RFC 4226 (HOTP), SHA-1/SHA-256/SHA-512, custom digit counts (6/7/8), custom periods, `otpauth://` URI parsing and generation, and optional Steam Guard support (`steam` feature). Pure Rust, zero C dependencies, compiles on all 5 platforms + `wasm32`.
  - *Caveat:* Enable `zeroize` feature on `totp-rs` so secret bytes are wiped on drop; disable its default QR image generator if using Private Base's existing `qrcode 0.14` crate to avoid duplicate QR deps.
- **Passkey Authenticator Storage (BasePass Acting as a Passkey Provider) — `passkey-authenticator` + `passkey-types` (`0.6.1` from `1Password/passkey-rs`, MIT OR Apache-2.0, Actively Maintained by 1Password):**
  - *Why:* Production-grade, pure-Rust CTAP2 / WebAuthn authenticator implementation written and maintained by **1Password** specifically for storing and executing passkeys inside a password manager! Supports resident/discoverable credentials, P-256 / Ed25519 signing, `userVerification`, `clientDataHash` handling, and **CTAP2 `hmac-secret` / PRF extension** (so passkeys stored *inside* BasePass can even support PRF for third-party websites!). Pluggable `CredentialStore` trait maps directly onto BasePass's encrypted SQLite vault items.
  - *5-Platform Status:* Pure Rust core works identically on Linux, macOS, Windows, iOS, and Android. On each OS, only the thin OS broker shell differs (`ASCredentialProviderViewController` on iOS/macOS, `CredentialProviderService` on Android 14+, Windows 11 Passkey Provider COM plugin, Browser Extension on desktop/Linux).

---

### 3.3 WebAuthn Client / PRF & FIDO2 `hmac-secret` (5-Platform Native + Browser)

Unlocking a BasePass vault with a passkey or FIDO2 hardware key requires **client-side** WebAuthn PRF / CTAP2 `hmac-secret` ceremonies. No single Rust crate covers all 5 platforms because iOS/macOS/Android restrict platform passkeys to OS-native frameworks, while Windows restricts raw USB HID FIDO2 access to `webauthn.dll`.

- **Recommended Architecture (One Choice per Layer):**
  1. **Desktop FIDO2 `hmac-secret` + Windows Hello PRF (`Linux`, `Windows`, `macOS` USB keys) — `webauthn-authenticator-rs` (`0.6.3`, MPL-2.0, Kanidm / `webauthn-rs` team, Actively Maintained):**
     - *Why:* Actively maintained companion to `webauthn-rs 0.6.3` (which Private Base Platform already pins!). Crucially, it supports **both** native Windows `webauthn.dll` (`win10` feature — mandatory on Windows 10/11 where raw USB HID access to FIDO2 keys is blocked for non-elevated apps!) **and** direct USB HID CTAP2.1 `hmac-secret` on Linux and macOS (`usb` feature).
     - *License note:* `MPL-2.0` is file-level copyleft (identical to `uniffi` and `webauthn-rs` already approved in Private Base). If strict MIT/Apache-2.0-only is required for Linux/macOS USB-only FIDO2, `ctap-fido2` (`0.2.0`, MIT) is a lighter alternative, but it lacks `webauthn.dll` support on Windows—making `webauthn-authenticator-rs` the stronger unified desktop choice.
  2. **macOS 15+ & iOS 18+ Platform Passkeys (iCloud Keychain PRF) — `objc2-authentication-services` (`0.3.2`, Zlib OR Apache-2.0 OR MIT, `objc2` team, Actively Maintained):**
     - *Why:* Exposes `ASAuthorizationPlatformPublicKeyCredentialProvider` and `ASAuthorizationPublicKeyCredentialPRFAssertionInput` directly from Rust (or via a thin Swift shim when hosted in an iOS/macOS app bundle). *Flagged gap:* Requires macOS 15+ / iOS 18+ and an Apple Associated Domains (`webcredentials:basepass.app`) entitlement!
  3. **Android 14+ Platform Passkeys (Google Password Manager + USB/NFC PRF) — Android Jetpack `androidx.credentials` via `jni` (`0.21.1`, already in Private Base):**
     - *Why:* Android Credential Manager is a Kotlin/Java Activity-bound UI API; there is no pure-Rust NDK equivalent. A ~100-line Kotlin helper invoked over JNI/UniFFI passes the WebAuthn JSON with `"extensions": {"prf": {"eval": {"first": ...}}}` and returns the 32-byte PRF output to Rust (`PasskeyPrfCeremonyOutput`).
  4. **Browser (Sends / Secret Requests / Future Web Client):** Native `navigator.credentials.get()` via `web-sys` (already used in Private Base's `privatebase-wasm`).

---

### 3.4 Password / Passphrase Generation, Strength Estimation & Breach Monitoring (HIBP)

- **Passphrase Wordlist — `eff-wordlist` (`1.0.3`, MIT / CC-BY-3.0 EFF lists, Stable) + `bip39` (`3.0.0`, CC0-1.0, already in Private Base):**
  - *Why NOT `passwords` (`3.1`) or `chbs` (`0.1.1`)?* Both `passwords` and `chbs` have low/dormant maintenance and pull unnecessary `rand` version mismatches (Private Base is on `rand 0.10.5` / `getrandom 0.4.4`). Password/passphrase generation is security-critical and tiny (~100 LOC): use **`eff-wordlist 1.0.3`** for the audited EFF Large (7,776 words, ~12.92 bits/word) and EFF Short wordlists, combined with Private Base's `getrandom 0.4.4` using **modulo-bias-free rejection sampling** and unbiased Fisher-Yates shuffling for character passwords (supporting length, uppercase/lowercase/digits/symbols, exclude-ambiguous `Il1O0`, minimum-per-class constraints, and Diceware separator/capitalization/number options). Zero `rand` conflicts, 100% pure Rust, all 5 platforms.
- **Password Strength Estimation — `zxcvbn` (`3.1.2`, MIT, Actively Maintained):**
  - *Why:* De-facto Rust port of Dropbox's `zxcvbn`. Evaluates realistic crack times, detects dictionary words, l33t-speak, keyboard walks, dates, repeats, and accepts `user_inputs` (username, email, domain) so passwords containing the site name or username are penalized. Runs 100% offline with zero network leakage on all 5 platforms.
- **Breach Monitoring (HIBP k-Anonymity) — Private Base's `reqwest` (`0.13.5`, `rustls`) + `sha1` (`0.11.0`, MIT OR Apache-2.0, RustCrypto):**
  - *Why:* Dedicated `hibp` wrapper crates on crates.io frequently lag behind `reqwest 0.13` / `rustls` or omit the Cloudflare `Add-Padding: true` side-channel mitigation. Implementing the HIBP Pwned Passwords Range API (`GET https://api.pwnedpasswords.com/range/{5-char-sha1-prefix}` with `Add-Padding: true`, discarding `:0` dummy rows) takes ~45 lines of pure Rust on top of Private Base's existing `reqwest 0.13.5` (`rustls`, zero OpenSSL) and RustCrypto's `sha1 0.11.0`. *(Strict policy: `sha1` is isolated in the `hibp` module only—never used for vault cryptography.)*

---

### 3.5 Import / Export Parsers

No single Rust crate parses every password manager's export format cleanly without dragging in Bitwarden's full GPL/internal SDK. The cleanest, most maintainable stack uses one specialized crate for binary KDBX plus standard structured-format crates:

- **KeePass (`.kdb` / `.kdbx` v3 & v4) — `keepass` (`0.18.9`, MIT, Actively Maintained):**
  - *Why:* Mature pure-Rust reader **and writer** for KeePass 1.x (`.kdb`) and KeePass 2.x / KeePassXC (`.kdbx` 3.1 & 4.0/4.1, including Argon2id/Argon2d, ChaCha20, AES-256, keyfiles, groups, history, TOTP, custom fields, and binary attachments). Enables both **Import from KeePassXC** (MVP) and **Export to `.kdbx`** (v1). All 5 platforms.
- **1Password (`.1pux` ZIP+JSON), Bitwarden (`JSON` / encrypted JSON / `CSV`), Proton Pass (`JSON` / `ZIP`), Dashlane (`JSON` / `CSV`), Apple Passwords / Chrome / Firefox / Edge (`CSV`), and FIDO CXF (`JSON`):**
  - **ZIP container — `zip` (`9.10.1`, MIT, Actively Maintained, `default-features = false, features = ["deflate"]`):** Pure-Rust ZIP reader/writer for `.1pux` (extracting `export.data` JSON + `files/` attachments) and Proton Pass ZIP exports.
  - **CSV — `csv` (`1.4.0`, Unlicense OR MIT, BurntSushi, Gold Standard):** Parses Chrome, Safari/Apple Passwords, Firefox, Edge, Bitwarden CSV, Dashlane CSV, LastPass CSV.
  - **JSON — `serde` (`1.0.230`) + `serde_json` (`1.0.157`) (already pinned in Private Base):** Typed importer/exporter structs for Bitwarden JSON, 1Password `.1pux` `export.data`, Proton Pass JSON, Dashlane JSON, and FIDO **Credential Exchange Format (CXF)** JSON.
  - *(v1 optional for PGP-encrypted Proton Pass `.pgp` archives: `pgp` / rPGP, MIT OR Apache-2.0.)*

---

### 3.6 URI Matching & Public Suffix List

- **URL Parsing — `url` (`2.5.9`, MIT OR Apache-2.0, Servo, already pinned in Private Base):**
  - *Why:* WHATWG-compliant URL parser handling IDNA/punycode, IPv4/IPv6, ports, paths, and custom schemes (`androidapp://com.example.app`, `iosapp://...`).
- **Public Suffix List (eTLD+1 Base Domain Matching) — `psl` (`2.1.280`, MIT OR Apache-2.0, Actively Maintained, already pinned in `privatebase-platform`):**
  - *Why `psl` over `publicsuffix 2.3.0`?* `psl` compiles Mozilla's Public Suffix List directly into fast, zero-allocation static Rust match tables (`psl::domain(host.as_bytes())`) updated automatically via CI releases—requiring **zero runtime network download** and minimal memory (crucial inside iOS Autofill Extensions and offline-first vaults!). Supports all 6 standard password-manager URI match modes: **Base Domain (eTLD+1, default)**, **Host** (scheme+host+port), **Starts With**, **Exact**, **Regex** (via `regex 1.13.2` already in Private Base, with size/DFA bounds to prevent ReDoS), and **Never**.

---

### 3.7 OS Keychain / Keystore & Platform Biometrics Bindings (All 5 Platforms)

- **OS Keystore (`os_binding_secret` & ordinary slots) — Reuse Private Base's `encrypted-sqlite::OsKeystore` directly (NO extra crate):**
  - Already wraps `keyring 3.6.3` (desktop macOS/Windows/Linux) + direct `Security.framework` FFI (`keystore.rs` / `keystore_ios.rs` with `...ThisDeviceOnly`) + JNI `AndroidKeyStore` StrongBox/TEE (`keystore_android.rs`).
  - *Linux headless fallback (v1 optional):* `oo7` (`0.4.x`, MIT) if BasePass needs an encrypted-file fallback when no D-Bus Secret Service exists on headless Linux or sandboxed Flatpak.
- **macOS & iOS Biometrics + Keychain `SecAccessControl` — `objc2-local-authentication` (`0.3.2`) + `objc2-security` (`0.3.2`) (Zlib OR Apache-2.0 OR MIT, Actively Maintained):**
  - *Why `objc2-*` over `security-framework 3.7.0`?* While `security-framework 3.7.0` is mature for macOS Keychain calls, it does not provide `LocalAuthentication` (`LAContext`) or `AuthenticationServices` (Passkey PRF / Autofill Extension). Using the unified **`objc2` family** (`objc2-local-authentication`, `objc2-security`, `objc2-authentication-services`, all at `0.3.2`) gives safe, idiomatic, actively maintained Apple bindings across **both macOS and iOS** with consistent memory management. *(Note: Private Base's `AppleBiometricProvider.swift` serves as the exact behavioral reference for `.biometryCurrentSet` vs `.userPresence` and error-code mapping.)*
- **Windows Biometrics & Native WebAuthn — `windows` (`0.62`, MIT OR Apache-2.0, Microsoft Official, Actively Maintained):**
  - *Why:* Official Microsoft Rust projection giving direct access to `Windows.Security.Credentials.KeyCredentialManager` (hardware-TPM-backed Windows Hello key signing), `UserConsentVerifier`, DPAPI (`CryptProtectData`/`CryptUnprotectData`), and `webauthn.dll` / Windows Hello availability checks—zero .NET runtime dependency.
- **Android Biometrics & Credential Manager — `jni` (`0.21.1`, MIT OR Apache-2.0, already pinned in Private Base) + thin Kotlin shim:**
  - *Why:* Android's `BiometricPrompt` + `AndroidKeyStore` (`CryptoObject`) and `CredentialManager` (PRF) require Android Java/Kotlin framework classes and an `Activity` context. BasePass can directly reuse/adapt Private Base's battle-tested `AndroidBiometricProvider.kt` (~460 LOC, zero Gradle dependencies beyond Android SDK!) bridged into Rust via `jni` / `uniffi`.
- **Linux Biometrics:** **No crate recommended for MVP** (flag as hardware-unsupported -> Master Password + FIDO2 `hmac-secret`). Optional v1 Polkit session unlock via `zbus` (MIT) only with explicit threat-model disclosure.

---

### 3.8 CLI, Interactive Prompts & Clipboard Auto-Clear

- **CLI Argument Parsing — `clap` (`4.6.10`, `features = ["derive"]`, MIT OR Apache-2.0, already pinned in Private Base):**
  - *Why:* Ecosystem standard, shell completions (`clap_complete`), manpages, zero version conflict with Private Base.
- **Interactive Prompts — `inquire` (`0.9.5`, MIT, Actively Maintained):**
  - *Why `inquire` over `dialoguer`?* Richer interactive TUI primitives out of the box: masked password entry with confirmation (`Password`), fuzzy-filterable vault item picker (`Select`), multi-select tags (`MultiSelect`), and clean terminal restoration on `Ctrl-C`. Works on macOS, Linux, and Windows.
- **Clipboard & Auto-Clear — `arboard` (`3.7.0`, MIT OR Apache-2.0, 1Password-maintained!, Actively Maintained):**
  - *Why:* Maintained by **1Password** specifically with password-manager security in mind! Supports macOS, Windows, and Linux (X11 + Wayland via `wayland-data-control`), **including native OS history-exclusion flags** (`SetExtApple::exclude_from_history` -> `org.nspasteboard.ConcealedType`, `SetExtWindows::exclude_from_history` -> `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0`, `SetExtLinux::exclude_from_history` -> `x-kde-passwordManagerHint`).
  - *Auto-clear behavior:* After copying a secret, BasePass stores `BLAKE3(copied_secret)` (never the plaintext!) in a background timer (default 30 s desktop / 60 s mobile). When the timer fires, it reads the clipboard, checks if `BLAKE3(current_clipboard) == saved_hash`, and clears the clipboard only if unchanged—avoiding clobbering unrelated text the user copied later.
  - *Mobile platforms (iOS / Android):* `arboard` is desktop-only. On iOS use `UIPasteboard.setItems(..., options: [.localOnly: true, .expirationDate: now + 60s])` (OS clears even if app is suspended!); on Android use `ClipboardManager` with `ClipDescription.EXTRA_IS_SENSITIVE = true` (API 33+) plus a foreground-service / timed clear where permitted.

---

### 3.9 Consolidated Recommended Dependency Table

| Need | Recommended Crate | Version | License | Maintenance | Platforms (L/M/W/i/A) | Why This Choice |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Password KDF | `argon2` | `0.6.0` | MIT OR Apache-2.0 | Active (RustCrypto) | All 5 + WASM | Already pinned in Private Base; pure Rust Argon2id v0x13 |
| Vault / Item AEAD | `chacha20poly1305` | `0.11.0` | MIT OR Apache-2.0 | Active (RustCrypto) | All 5 + WASM | Already pinned in Private Base; XChaCha20 192-bit nonces, `zeroize` |
| KDF / Hash | `blake3` | `1.8.9` | CC0-1.0 OR Apache-2.0 | Active | All 5 + WASM | Already pinned in Private Base; fast domain-separated KDF |
| PQ Hybrid KEM & Sig | `sealed-envelope` (PB) | `0.1.0` | MIT OR Apache-2.0 | Active (BaseDatum) | All 5 + WASM | Reuses Private Base audited X-Wing HPKE + ML-DSA-65/Ed25519 |
| Memory Zeroize | `zeroize` | `1.9.2` | MIT OR Apache-2.0 | Active (RustCrypto) | All 5 + WASM | Already pinned in Private Base |
| Type-Safe Secrets | `secrecy` | `0.10.3` | MIT OR Apache-2.0 | Active (iqlusion) | All 5 + WASM | `SecretBox`/`SecretString` redaction + explicit `ExposeSecret` |
| TOTP / HOTP | `totp-rs` | `6.0.0` | MIT | Active | All 5 + WASM | RFC 6238/4226, `otpauth://`, Steam, pure Rust, zeroize support |
| Stored Passkeys | `passkey-authenticator` | `0.6.1` | MIT OR Apache-2.0 | Active (1Password) | All 5 + WASM | Battle-tested 1Password CTAP2/WebAuthn authenticator + `hmac-secret` |
| Desktop FIDO2 / PRF | `webauthn-authenticator-rs` | `0.6.3` | MPL-2.0 | Active (Kanidm) | L / M / W | Unified USB HID `hmac-secret` + native Windows `webauthn.dll` |
| Apple Bio & Passkey PRF | `objc2-local-authentication`, `objc2-security`, `objc2-authentication-services` | `0.3.2` | Zlib OR Apache-2.0 OR MIT | Active (`objc2`) | M / i | Unified modern Rust bindings for Touch ID, Face ID, Keychain ACL, iOS/macOS PRF |
| Windows Hello / DPAPI | `windows` | `0.62` | MIT OR Apache-2.0 | Active (Microsoft) | W | Official bindings for `KeyCredentialManager`, `UserConsentVerifier`, DPAPI |
| Android Keystore / Bio | `jni` (+ Kotlin shim) | `0.21.1` | MIT OR Apache-2.0 | Active | A | Already pinned in Private Base; bridges `BiometricPrompt` + `CredentialManager` |
| OS Keystore | `encrypted-sqlite` (PB) | `0.1.0` | MIT OR Apache-2.0 | Active (BaseDatum) | All 5 | Already implements 5-platform `OsKeystore` (Keychain/StrongBox/DPAPI/SecretService) |
| Passphrase Wordlist | `eff-wordlist` (+ `bip39`) | `1.0.3` (`3.0.0`) | MIT / CC0-1.0 | Stable | All 5 + WASM | Audited EFF Large/Short lists + `getrandom` unbiased rejection sampling |
| Strength Estimator | `zxcvbn` | `3.1.2` | MIT | Active | All 5 + WASM | Offline realistic entropy & pattern analysis with `user_inputs` |
| HIBP Breach Check | `reqwest` + `sha1` | `0.13.5` / `0.11.0` | MIT OR Apache-2.0 | Active | All 5 | Reuses PB `reqwest` (`rustls`); adds `Add-Padding: true` in ~45 LOC |
| KeePass Import/Export | `keepass` | `0.18.9` | MIT | Active | All 5 | Pure-Rust `.kdb` & `.kdbx` v3/v4 reader & writer incl. attachments |
| 1PUX / CSV / JSON | `zip`, `csv`, `serde_json` | `9.10.1` / `1.4.0` / `1.0.157` | MIT / Unlicense | Active | All 5 | Covers 1Password `.1pux`, Bitwarden, Proton Pass, Dashlane, Chrome/Safari/FF, CXF |
| URI Matching | `url` + `psl` | `2.5.9` / `2.1.280` | MIT OR Apache-2.0 | Active | All 5 + WASM | Both already pinned in PB; offline static eTLD+1 matching |
| SSH Keys & Agent (v1) | `ssh-key` + `ssh-agent-lib` | `0.7.1` / `0.3.0` | MIT OR Apache-2.0 | Active | L / M / W (keys: All 5) | Pure-Rust Ed25519/RSA/ECDSA SSH keys + Unix socket & Windows named pipe agent |
| CLI & Prompts | `clap` + `inquire` | `4.6.10` / `0.9.5` | MIT OR Apache-2.0 / MIT | Active | L / M / W | `clap` already in PB; `inquire` provides masked passwords & fuzzy pickers |
| Desktop Clipboard | `arboard` | `3.7.0` | MIT OR Apache-2.0 | Active (1Password) | L / M / W | Built-in concealed/history-exclusion flags on macOS/Windows/Linux |

---

## 4. Open Questions for the Owner

1. **Upstream Private Base `VaultedDatabase` & Multi-DB RAM Isolation (`known-gaps.md` #7):**
   Should we promote `sync_engine::VaultedDatabase` into the high-level `privatebase` Rust facade (and prioritize fixing `known-gaps.md` #7 in `InMemoryKeyRing`) before BasePass MVP, or have `basepass-core` depend directly on `sync-engine` and lock all vaults of an account atomically via `LockGroup`?
2. **Hosted Web App Domain for Sends & Collaborative Secret Requests:**
   What domain (e.g., `send.basepass.app` / `request.basepass.app` / `basepass.io/s/`) will serve the static SRI-pinned WASM viewer for Sends (`LinkMode::View`) and the Collaborative Secret Request submission web app (`LinkMode::Edit` + X-Wing HPKE)? Also confirm the default Send reach policy: `Auto` (offline store copy, no `max_opens`) vs. `Devices` (exact `max_opens`, requires an online sender device).
3. **Per-Item Key Layer (`ItemKey`) Scope for MVP:**
   Confirm adopting the recommended per-item random 256-bit `ItemKey` (`XChaCha20-Poly1305` + row-binding AAD) layered inside Private Base vaults from Day 1 (avoids a breaking vault schema migration later and prevents ciphertext swapping across shared-vault rows).
4. **Thin Native Autofill & Passkey Provider Shims on iOS / macOS / Android (v1):**
   Confirm that v1 may ship thin native Swift (`ASCredentialProviderViewController`) and Kotlin (`AutofillService` + `CredentialProviderService`) OS extension targets linked against `basepass-core` via UniFFI (while the main app UI uses `anomalyco/rune`), since iOS/Android OS extension lifecycles and memory limits cannot host a full GPU renderer.
5. **Linux Biometric Policy:**
   Should Linux remain strictly **Master Password + FIDO2 `hmac-secret` hardware key** (hardware-backed only), or also offer an opt-in Polkit + `fprintd` session-only quick unlock in v1 with an explicit threat-model warning?
6. **`MPL-2.0` License Approval for `webauthn-authenticator-rs`:**
   Confirm `webauthn-authenticator-rs 0.6.3` (`MPL-2.0`, file-level copyleft—same policy Private Base already uses for `uniffi`, `webauthn-rs`, and `prio`) is acceptable for desktop FIDO2 `hmac-secret` + Windows `webauthn.dll` support.

---

## 5. Proposed Implementation Work Packages

Work packages are ordered by dependency and mapped to **MVP**, **v1**, and **Later** phases.

| ID | Phase | Work Package Title | One-Line Scope | Dependencies |
| :--- | :---: | :--- | :--- | :--- |
| **WP-CF-01** | **MVP** | **Vault Core & Key Hierarchy (`basepass-core`)** | Open/seal vaults via `sync_engine::VaultedDatabase`, define synced SQLite item/attachment schemas with Secret Columns + Column History, and implement per-item `ItemKey` AEAD wrapping/unwrapping with `secrecy`/`zeroize`. | Private Base `sync-engine`, `sealed-envelope`, `encrypted-sqlite` (decision on Q1 & Q3) |
| **WP-CF-02** | **MVP** | **Multi-Method Unlock & 5-Platform KeyGates** | Wire Master Password (Argon2id 64 MiB desktop / 19 MiB mobile), Recovery Kit (`account-recovery`), and platform `BiometricProvider` implementations (`objc2-*` macOS/iOS, `windows` `KeyCredentialManager`, JNI Kotlin Android, Linux fallback). | **WP-CF-01** |
| **WP-CF-03** | **MVP** | **Passkey PRF & FIDO2 `hmac-secret` Unlock Gate** | Implement `KeyGateKind::PasskeyPrf` and M22 double-ceremony enrollment + periodic self-test using `webauthn-authenticator-rs` (L/M/W), `objc2-authentication-services` (macOS 15+/iOS 18+), and Android `CredentialManager` JNI bridge. | **WP-CF-02** (decision on Q6) |
| **WP-CF-04** | **MVP** | **Item Types, URI Matching, Generator & TOTP** | Implement typed item payloads (Login, Secure Note, Card, SSH Key, API Key, Custom Fields, `BlobRef` Attachments), `url`+`psl` 6-mode URI matching, unbiased CSPRNG password/EFF-passphrase generator, `zxcvbn` meter, and `totp-rs` authenticator. | **WP-CF-01** |
| **WP-CF-05** | **MVP** | **Stored Passkey Authenticator Engine** | Integrate 1Password's `passkey-authenticator` (`0.6.1`) with a `CredentialStore` backed by BasePass vault items (storing P-256/Ed25519 private keys inside per-item `encrypted_payload`, supporting CTAP2 `hmac-secret`). | **WP-CF-01**, **WP-CF-04** |
| **WP-CF-06** | **MVP** | **BasePass Sends (`share_link` View Mode)** | Build `basepass_sends` projection table and Send lifecycle (text + `BlobRef` files, expiry, generated/custom Argon2id password, `max_opens` with `Devices` reach guard, instant revoke) over Private Base `share_link`. | **WP-CF-01** (decision on Q2) |
| **WP-CF-07** | **MVP** | **Collaborative Secret Requests (X-Wing Blind Drop)** | Implement per-request X-Wing KEM keypair generation, signed manifest request creation via `share_link(LinkMode::Edit)`, static WASM respondent form sealing submissions to `req_pk`, and requester-only vault ingestion + auto-revoke. | **WP-CF-01**, **WP-CF-06** (decision on Q2) |
| **WP-CF-08** | **MVP** | **Core Importers & Encrypted Backups** | Implement MVP importers for Bitwarden JSON, 1Password `.1pux` (`zip`+`serde_json`), KeePass `.kdbx` 3/4 (`keepass`), and Chrome/Safari/Firefox CSV (`csv`), plus Private Base `.privatebase-backup` and plaintext JSON export. | **WP-CF-04** |
| **WP-CF-09** | **MVP** | **BasePass CLI (`bp`) & Secure Clipboard** | Build `clap`+`inquire` CLI (`unlock`, `lock`, `get`, `create`, `totp`, `gen`, `send`, `request`, `import`, `recovery`) with `arboard` OS-concealed clipboard + hash-checked auto-clear and OS process dump hardening. | **WP-CF-02**, **WP-CF-04**, **WP-CF-06**, **WP-CF-07**, **WP-CF-08** |
| **WP-CF-10** | **v1** | **Watchtower & HIBP k-Anonymity Engine** | Implement local Password Health reports (weak via `zxcvbn`, reused via salted local BLAKE3 hash, HTTP URIs, expiring cards, 2FA-capable sites) and padded HIBP Range API (`Add-Padding: true`, `reqwest`+`sha1`). | **WP-CF-04** |
| **WP-CF-11** | **v1** | **Shared Vaults & Family/Team RBAC** | Expose multi-vault sharing built on Private Base `shares-v1` + `roles-v1` (`owner`/`admin`/`editor`/`viewer`), per-shared-vault `VaultItemKey` rotation on member removal, and `LockGroup` multi-vault management. | **WP-CF-01**, **WP-CF-02** |
| **WP-CF-12** | **v1** | **OS Autofill, Passkey Extensions & Browser Bridge** | Ship native messaging host for Chrome/Firefox/Safari/Edge extension, UniFFI-backed Swift `ASCredentialProviderViewController` (iOS/macOS), Kotlin `AutofillService`+`CredentialProviderService` (Android), and Windows 11 Passkey Provider plugin. | **WP-CF-02**, **WP-CF-04**, **WP-CF-05** (decision on Q4) |
| **WP-CF-13** | **v1** | **Desktop SSH Agent & `bp run` Secret Injection** | Implement `ssh-key` + `ssh-agent-lib` desktop daemon (Unix socket on macOS/Linux, Named Pipe on Windows) with biometric/prompt approval + Git commit signing, plus `bp run -- <cmd>` env injection. | **WP-CF-04**, **WP-CF-09** |
| **WP-CF-14** | **v1** | **Full Portability Suite (Proton/Dashlane + KDBX Export + FIDO CXP/CXF)** | Add Proton Pass JSON/ZIP (`pgp` optional), Dashlane JSON/CSV, KeePass `.kdbx` export (`keepass`), and FIDO Credential Exchange Format/Protocol (CXF JSON + iOS/Android CXP handshakes). | **WP-CF-05**, **WP-CF-08**, **WP-CF-12** |
| **WP-CF-15** | **Later** | **Travel Mode, Emergency Access & Audit Export** | Implement Travel Mode (selective local vault wipe + clean re-sync), Guardian/Emergency Access on Private Base's recovery seam, and tamper-evident audit exports (`audit-export`/`evidence-verify`). | **WP-CF-11** |

---

## 6. References & Sources

### Private Base Local Sources (Audited Directly)
- Workspace dependencies & pinned crypto crates: `/Users/sky/Develop/BaseDatum/privatebase/Cargo.toml` and `/Users/sky/Develop/BaseDatum/privatebase-platform/Cargo.toml`
- Cryptographic inventory & key hierarchy: `/Users/sky/Develop/BaseDatum/privatebase/docs/security-audit/crypto-inventory.md`
- Security audit open findings (`known-gaps.md` #7, #13–#15): `/Users/sky/Develop/BaseDatum/privatebase/docs/security-audit/known-gaps.md`
- Secret Columns, Key Gates, App-Lock & Column History: `/Users/sky/Develop/BaseDatum/privatebase/docs/contract-secrets-lock.md`, `/Users/sky/Develop/BaseDatum/privatebase/website/docs/guides/app-lock-and-unlock.md`, `/Users/sky/Develop/BaseDatum/privatebase/crates/sync-engine/src/app_lock/vault.rs`, `/Users/sky/Develop/BaseDatum/privatebase/crates/device-keys/src/{unlock_envelope.rs,biometric.rs,key_gate.rs}`
- Passkey PRF M22 safeguards & test matrix: `/Users/sky/Develop/BaseDatum/privatebase/crates/device-keys/src/passkey_factor.rs`, `/Users/sky/Develop/BaseDatum/privatebase/docs/passkey-matrix.md`
- Account & Vault Recovery Kit: `/Users/sky/Develop/BaseDatum/privatebase/docs/account-recovery.md`, `/Users/sky/Develop/BaseDatum/privatebase/docs/contract-recovery.md`
- Share by Link (`link-core`, Sends & Edit/Join links): `/Users/sky/Develop/BaseDatum/privatebase/docs/contract-share-links.md`, `/Users/sky/Develop/BaseDatum/privatebase/website/docs/guides/share-links.md`
- Cross-account Shares, Roles & Sealed Streams: `/Users/sky/Develop/BaseDatum/privatebase/docs/contract-roles.md`, `/Users/sky/Develop/BaseDatum/privatebase/docs/collab-streams.md`
- 5-Platform OS Keystore & Biometric SDK Reference Adapters: `/Users/sky/Develop/BaseDatum/privatebase/crates/encrypted-sqlite/src/{keystore.rs,keystore_ios.rs,keystore_android.rs}`, `/Users/sky/Develop/BaseDatum/privatebase/sdks/swift/Sources/PrivateBase/AppleBiometricProvider.swift`, `/Users/sky/Develop/BaseDatum/privatebase/sdks/kotlin/android/src/main/kotlin/io/privatebase/AndroidBiometricProvider.kt`, `/Users/sky/Develop/BaseDatum/privatebase/sdks/dotnet/src/PrivateBase/WindowsHelloBiometricProvider.cs`

### External Crate, Standards & Platform Documentation
- Rust Crates (crates.io / docs.rs):
  - `totp-rs` v6.0.0: https://crates.io/crates/totp-rs
  - `passkey-authenticator` v0.6.1 (`1Password/passkey-rs`): https://crates.io/crates/passkey-authenticator and https://github.com/1Password/passkey-rs
  - `webauthn-authenticator-rs` v0.6.3: https://crates.io/crates/webauthn-authenticator-rs
  - `ctap-fido2` v0.2.0: https://crates.io/crates/ctap-fido2
  - `secrecy` v0.10.3: https://crates.io/crates/secrecy
  - `zeroize` v1.9.2: https://crates.io/crates/zeroize
  - `zxcvbn` v3.1.2: https://crates.io/crates/zxcvbn
  - `keepass` v0.18.9: https://crates.io/crates/keepass
  - `eff-wordlist` v1.0.3: https://crates.io/crates/eff-wordlist
  - `psl` v2.1.280: https://crates.io/crates/psl
  - `arboard` v3.7.0: https://crates.io/crates/arboard
  - `inquire` v0.9.5: https://crates.io/crates/inquire
  - `objc2-local-authentication`, `objc2-security`, `objc2-authentication-services` v0.3.2: https://crates.io/crates/objc2-local-authentication
  - `windows` v0.62: https://crates.io/crates/windows
  - `ssh-key` v0.7.1 & `ssh-agent-lib` v0.3.0: https://crates.io/crates/ssh-key and https://crates.io/crates/ssh-agent-lib
  - `zip` v9.10.1, `csv` v1.4.0, `sha1` v0.11.0: https://crates.io/crates/zip, https://crates.io/crates/csv, https://crates.io/crates/sha1
- Standards & Platform Security References:
  - Private Base Live Docs: https://privatebase.io and https://docs.privatebase.io
  - W3C WebAuthn Level 3 & PRF Extension / FIDO Alliance CXP & CXF: https://fidoalliance.org/
  - Have I Been Pwned Pwned Passwords Range API & `Add-Padding`: https://haveibeenpwned.com/API/v3#PwnedPasswords
  - Apple Credential Provider Extensions (`ASCredentialProviderViewController`) & `ASAuthorizationPublicKeyCredentialPRFAssertionInput`: https://developer.apple.com/documentation/authenticationservices
  - Android Credential Manager (`CredentialProviderService`) & `BiometricPrompt`: https://developer.android.com/identity/sign-in/credential-manager
  - Windows WebAuthn API (`webauthn.dll`) & Windows Hello `KeyCredentialManager`: https://learn.microsoft.com/en-us/windows/uwp/security/microsoft-passport
  - 1Password `.1pux` Export Specification: https://support.1password.com/1pux-format/

