# Arxiph Cryptography Inventory

*Public security specification for `arxiph.com/security`. Reflects Arxiph built on Private Base (`9f0ea853`) with zero custom ciphers, zero custom KDFs, and zero custom combiners.*

## Overview

Arxiph is a local-first, zero-server password manager. Every vault item is encrypted on your device before it ever touches disk or sync, using audited post-quantum and 256-bit symmetric primitives.

- **Inventoried primitives:** **38 inventoried primitives** across `crates/` and pinned `BaseDatum/privatebase@9f0ea853` (**16 post-quantum, 9 hybrid, 13 classical** with documented external-standard or pending-upstream reasons; 0 unexplained classical paths in Arxiph).

- **Default for new vaults:** **CNSA 2.0** (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`, `XChaCha20-Poly1305`, `BLAKE3`, `Argon2id`).
- **Standard profile (existing vaults & interoperability):** **Hybrid post-quantum** (`X-Wing = X25519 + ML-KEM-768`, RFC 10073 composite `ML-DSA-65 + Ed25519`).
- **Passkeys:** Post-quantum **ML-DSA-65 (COSE `-49`)** and **ML-DSA-87 (COSE `-50`)** are **enabled by default** and chosen automatically whenever a website offers them.
- **Post-quantum TLS with honest fallback tracking:** On local loopback links between Arxiph and local agents (`LocalCa`), Arxiph always enforces PQ-only TLS 1.3. For outbound third-party HTTPS/TLS (`arxiph-proxy` and opt-in HIBP checks), **CNSA 2.0** (and per-endpoint `require_pq`) strictly refuses classical-only servers with an actionable error naming the host; **Standard** mode offers hybrid ML-KEM groups first, allows classical TLS 1.3 fallback (`X25519`/`P-256`/`P-384`) so legacy third-party APIs keep working, and records every classical fallback as a warning in the proxy audit log and **Quantum exposure**.
- **Honest exposure reporting:** Anything that still depends on classical public-key cryptography — whether due to a website, OpenSSH, hardware security keys, or upstream Private Base transport — is surfaced explicitly in **Quantum exposure** inside the app.

---

## Vault Security Levels

| Setting | Key Encapsulation (Wrap) | Digital Signatures | Controlled TLS 1.3 Transport | Default |
| :--- | :--- | :--- | :--- | :--- |
| **CNSA 2.0** | Pure FIPS 203 `ML-KEM-1024` HPKE (`HKDF-SHA384` + `AES-256-GCM`, `alg_id 0x02`) | Pure FIPS 204 `ML-DSA-87` (`alg_id 0x12`) | `SECP384R1MLKEM1024` / `MLKEM1024`, `TLS_AES_256_GCM_SHA384` (refuses classical-only and ML-KEM-768-only servers, naming host & how to allow) | **Default ON for new vaults** |
| **Standard** | Hybrid HPKE `X-Wing` (`X25519 + ML-KEM-768`, `alg_id 0x01`) | RFC 10073 Composite `ML-DSA-65 + Ed25519` (`alg_id 0x01`) | Loopback CA server: PQ-only (`SECP384R1MLKEM1024`/`X25519MLKEM768`). Upstream APIs & HIBP: offers ML-KEM first with `X25519`/`P-256`/`P-384` fallback flagged in proxy audit & Quantum exposure (per-endpoint `require_pq` refuses classical) | Existing vaults until upgraded |

- **Shared vaults** automatically enforce the **stricter** security level across all members (`CNSA 2.0` overrides `Standard`). Post-eviction rotation generates fresh per-item `ItemKey`s and independent per-attachment keys, re-encrypts all item bodies and attachments, seals level-matched handoff envelopes (`ML-KEM-1024` + `ML-DSA-87` on `CNSA 2.0`, `X-Wing` + `ML-DSA-65/Ed25519` on `Standard`), and commits atomically inside one SQLite transaction.
- **Upgrading a vault's level** is one-way (`Standard -> CNSA 2.0`; downgrading a `CNSA 2.0` vault to `Standard` is refused) and verifies every real enrolled device, agent seat, and shared-vault member in `vault_key_participants` first. If any participant lacks a compatible key, Arxiph refuses the change and lists each one until re-enrolled. Once compatible, Arxiph atomically rotates the vault item key, re-wraps every item and attachment key, persists signed handoff envelopes into `vault_key_handoffs`, and updates `vault_meta` inside a single SQLite transaction.

---

## Algorithm Register

### Post-Quantum & Grover-Safe Symmetric Primitives

| Function | Algorithm | Security Level | Where Used |
| :--- | :--- | :--- | :--- |
| Vault & item symmetric encryption | `XChaCha20-Poly1305` (256-bit key, 192-bit random nonce) | **PQ-safe (128-bit Grover)** | Per-item keys, item payloads, attachments, local IPC frames |
| Encrypted local database & sealed blobs | `AES-256-GCM-SIV` / `AES-256-GCM` | **PQ-safe (128-bit Grover)** | Encrypted SQLite pages, WAL frames, sealed blob chunks, CNSA 2.0 HPKE AEAD |
| Key derivation & digests | `BLAKE3` (domain-separated `derive_key`) | **PQ-safe (128-bit Grover)** | Vault/item/attachment key hierarchy, export manifests, reuse grouping |
| Master-password KDF | `Argon2id` (64 MiB desktop / 19 MiB mobile) | **PQ-safe (memory-hard)** | Local vault unlock |
| Recipient key wrapping (CNSA 2.0) | `HPKE ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM` (`alg 0x02`) | **PQ (NIST Category 5)** | CNSA 2.0 vaults, device/seat handoffs, shared-vault eviction handoffs, Emergency Access |
| Signatures (CNSA 2.0) | `ML-DSA-87` (FIPS 204, `alg 0x12`) | **PQ (NIST Category 5)** | CNSA 2.0 vault exports, level handoffs, shared-vault eviction receipts, Emergency Access |
| Website passkeys (PQ) | `ML-DSA-65` (`-49`), `ML-DSA-87` (`-50`), `ML-DSA-44` (`-48`) | **PQ (FIPS 204)** | Default-on WebAuthn passkeys whenever Relying Party advertises ML-DSA |
| One-time codes (TOTP / HOTP) | `HMAC-SHA1` / `HMAC-SHA256` / `HMAC-SHA512` | **PQ-safe (symmetric MAC)** | 2FA code generation (symmetric — not vulnerable to Shor's algorithm) |
| Protocol auth (AWS SigV4 / Postgres) | `HMAC-SHA256`, `PBKDF2-HMAC-SHA256` | **PQ-safe (symmetric)** | Local proxy SigV4 signing & Postgres SCRAM-SHA-256 |
| Entropy source | OS CSPRNG (`getrandom`) | **PQ-safe** | All keys, nonces, credential IDs, password & passphrase generator |
| Security code (60 digits) and QR | `BLAKE3` derive-key over both contact fingerprints | **Post-quantum (hash)** | Contacts verify modal |
| Contact link ciphertext | `XChaCha20-Poly1305`, key `BLAKE3` derive-key from 32-byte link entropy | **Post-quantum (symmetric)** | Settings › Account contact link |

### Hybrid Post-Quantum Primitives

| Function | Algorithm | Security Level | Where Used |
| :--- | :--- | :--- | :--- |
| Recipient key wrapping (Standard) | `HPKE X-Wing (X25519 + ML-KEM-768)` + `ChaCha20-Poly1305` (`alg 0x01`) | **Hybrid (NIST Category 3)** | Standard vaults, shared vault eviction handoffs, Emergency Access, Request links |
| Signatures (Standard) | `RFC 10073 ML-DSA-65 + Ed25519` strict AND-gate (`alg 0x01`) | **Hybrid (NIST Category 3)** | Standard vault exports, `.pbevidence` packs, Emergency Access, Travel Mode, MCP receipts, Link Viewer releases |
| Local IPC channel | Ephemeral `X-Wing` + `XChaCha20-Poly1305` | **Hybrid** | Desktop ↔ CLI, browser native host, MCP server, SSH agent, Windows passkey plugin |
| Controlled HTTPS / TLS transport | `TLS 1.3` PQ/hybrid (`SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`) | **Hybrid / PQ (strict in CNSA 2.0 & loopback)** | Local loopback MITM server stays PQ-only. Upstream proxy, protocol endpoints, and HIBP refuse classical-only servers in CNSA 2.0 or per-endpoint `require_pq`; Standard mode prefers ML-KEM first and flags classical TLS 1.3 fallback (`X25519`/`P-256`/`P-384`) in audit & Quantum exposure |
| Share message chain certificates | `ML-DSA-65 + Ed25519` | **Hybrid** | Private Base share message stream epoch certificates |
| Contact identity signatures (cards, bindings, requests, accepts, envelopes) | Composite `Ed25519 + ML-DSA-65` (Private Base `sealed-envelope`) | **Hybrid** | Handles & contacts (`privatebase::contacts`) |
| Sealing to a contact (requests, accepts, envelopes, share offers) | `X-Wing` HPKE + `XChaCha20-Poly1305` | **Hybrid** | Handles & contacts |
| Handle transparency log tree heads and config | Composite `Ed25519 + ML-DSA-65` | **Hybrid** | Directory answers verified by Private Base |
| Directory TLS | TLS 1.3 `X25519MLKEM768` only (`FirstPartyPqOnlyTls13`) | **Hybrid** | Handle directory and hosted auth |

### Named Classical Exceptions (Transparently Surfaced)

Arxiph does not hide classical dependencies. Every remaining classical primitive exists because of an external protocol, hardware token, or an upstream Private Base component currently migrating to PQ-only:

| Item | Algorithm | Why Classical | Surfaced in Quantum Exposure? |
| :--- | :--- | :--- | :--- |
| **Legacy website passkeys** | `ES256 (-7)`, `EdDSA (-8)`, `Ed25519 (-19)`, `ES384`, `ES512`, `RS256` | Website did not advertise ML-DSA during passkey registration | Yes (`Classical` badge + `Rotate` when PQ option exists) |
| **SSH keys** | `Ed25519`, `ECDSA P-256/P-384/P-521`, `RSA >= 2048` (SHA-2 only) | OpenSSH `PROTOCOL.agent` / `SSHSIG` has no standardized PQ user signing key yet. Arxiph supports P-384 keygen to avoid accelerated P-256/Ed25519 migration. | Yes (`Classical` badge + `Rotate` for Ed25519/P-256/RSA) |
| **FIDO2 hardware unlock keys** | `ECDSA P-256` (CTAP2) | Current hardware security keys do not ship ML-DSA firmware | Yes (`Classical` badge) |
| **Local proxy CA certificate** | `ECDSA P-384` (`SHA-384`) | Loopback-only X.509 cert (never added to any OS trust store); paired strictly with PQ TLS 1.3 key exchange | Outside USG accelerated P-256 list; loopback-only |
| **Opt-in HIBP breach check prefix** | `SHA-1` (first 5 hex chars only) | Required by external HIBP v3 Range API; `Add-Padding: true`, strict PQ TLS 1.3, suffix never leaves device | External hash prefix only (no public-key exposure) |
| **Share message stream per-frame signatures** | `Ed25519` | Named Private Base ratchet exception under hybrid `ML-DSA-65 + Ed25519` chain certs | Yes — listed as a named exception |
| **Private Base relay, Virtual Device & iroh P2P transport (`a823511f`)** | `classical (pending Private Base)` | TLS 1.3 prefers `X25519MLKEM768` but still permits classical fallback, and relay `HelloV4` / VD proofs / iroh `PeerId` use `Ed25519` until Private Base lands strict hybrid-only & PQ wire v6 | Yes — surfaced honestly as `classical (pending Private Base)` |
| **OS keystores & third-party vault imports** | Platform keystore APIs; Bitwarden/KeePass/CXF formats | Local OS hardware wrapping and one-time read-only migration into Arxiph's PQ vault | Local OS / import boundary only |
| **Handle labels (Private Base)** | `ECVRF-EDWARDS25519-SHA512-TAI` | No standard PQ VRF; protects only privacy of the handle set in the public log, never which key a handle maps to | No (not user key material) — listed here |
| **Lookup and connect tokens (Private Base)** | RFC 9474 blind RSA | Quota metering only; unlinkability is unconditional, forgery only abuses quota | No — listed here |
| **Private Base sign-in passkey** | WebAuthn `ES256`/`EdDSA` | Platform authenticators do not offer ML-DSA; authenticates the directory session only, not vault data | Yes — shown as "Sign-in passkey: classical" in Quantum Exposure when signed in with a passkey |
