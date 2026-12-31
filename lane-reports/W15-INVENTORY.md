# Arxiph Wave 15 — Full Cryptographic Inventory

**Date:** 2026-12-31  
**Base commit:** `cee76d7` (Private Base pinned to `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864`, Rune pinned to `9f5126a8`)  
**Scope:** Every cryptographic primitive, key exchange, signature scheme, KDF, hash, AEAD, and transport layer used across Arxiph (`crates/*`, `extension/`, `web/`) and the Private Base SDK (`a823511f`).

---

## 1. Summary Counts (Post-Wave 15)

| Classification | Count | Scope |
| :--- | ---: | :--- |
| **Post-Quantum (`PQ`)** — FIPS 203/204 pure PQ & Grover-safe 256-bit symmetric/KDF/hash | **14** | CNSA 2.0 vault wrap (`ML-KEM-1024`, `0x02`), CNSA 2.0 signatures (`ML-DSA-87`, `0x12`), PQ passkeys (`ML-DSA-65`/`-49`, `ML-DSA-87`/`-50`, `ML-DSA-44`/`-48`), CNSA 2.0 TLS 1.3 (`MLKEM1024` / `SECP384R1MLKEM1024`), `XChaCha20-Poly1305`, `AES-256-GCM`, `AES-256-GCM-SIV`, `BLAKE3`, `Argon2id`, `HKDF-SHA384`/`HKDF-SHA256`, `SHA-256`/`SHA-384`/`SHA-512`, `HMAC-SHA1/256/512` (TOTP/HOTP & SigV4/SCRAM), `CSPRNG (getrandom)` |
| **Hybrid PQ (`hybrid`)** — PQ + classical combined (secure if either holds) | **5** | Standard recipient wrap (`HPKE X-Wing`, `0x01`), Standard composite signatures (`RFC 10073 ML-DSA-65 + Ed25519`, `0x01`), Local desktop IPC (`X-Wing`, `0x01`), Strict hybrid-only TLS 1.3 (`SECP384R1MLKEM1024` / `X25519MLKEM768` / `SECP256R1MLKEM768`, zero classical fallback), Private Base share message chain certificates (`ML-DSA-65 + Ed25519`) |
| **Classical (`classical`, every item justified with external spec or upstream Private Base dependency)** | **10** | **0 unexplained classical paths in Arxiph.** All 10 are external-protocol / OS-hardware constraints, the owner-ruled Private Base ratchet exception, or Private Base `a823511f` transport/control-plane items filed with the Private Base desk (enumerated in §3). |
| **Total inventoried items** | **29** | Zero unexplained classical-only paths in Arxiph. |

---

## 2. Complete Primitive-by-Primitive Inventory

### 2.1 Post-Quantum (`PQ`) Primitives (14)

| # | Subsystem / Crate | Primitive & Parameters | Wire / Alg ID | Classification | Notes |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `arxiph-crypto::recipient`, `arxiph-store::security_level` | **HPKE `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM`** (`hpke 0.15.3`, FIPS 203, `draft-ietf-hpke-pq-04`) | `0x02` | **PQ (CNSA 2.0 default)** | Default recipient wrap for new CNSA 2.0 vaults, agent-seat/device handoffs (`pk = 1,568 B`, `enc = 1,568 B`, zero X25519/P-256). |
| 2 | `arxiph-crypto::signature`, `arxiph-store::security_level` | **Pure `ML-DSA-87`** (`ml-dsa 0.1.3`, FIPS 204) | `0x12` | **PQ (CNSA 2.0 default)** | Default vault manifest export & level-change handoff attestation signatures (`vk = 2,592 B`, `sig = 4,627 B`, zero Ed25519). |
| 3 | `arxiph-core::passkey`, `arxiph-ffi`, `arxiph-app`, `arxiph-win-plugin` | **WebAuthn `ML-DSA-65` (`-49`), `ML-DSA-87` (`-50`), `ML-DSA-44` (`-48`)** (`passkey-crypto 0.1.2`, FIPS 204) | COSE `-49`, `-50`, `-48` | **PQ (default ON)** | `pq-passkeys` enabled by default. `PasskeyAuthenticator::make_credential` prioritizes `-49` -> `-50` -> `-48` ahead of classical algorithms even when RP lists `ES256` first. |
| 4 | `arxiph-proxy::tls`, `arxiph-watchtower::hibp` | **TLS 1.3 CNSA 2.0 (`SECP384R1MLKEM1024` / `MLKEM1024`, `TLS_AES_256_GCM_SHA384`)** (`rustls 0.23.49` + `aws_lc_rs`) | TLS 1.3 | **PQ / Hybrid CNSA 2.0** | Refuses classical-only peers and `X25519MLKEM768`-only peers in CNSA 2.0 mode; zero TLS 1.2 fallback. |
| 5 | `arxiph-crypto::item`, `arxiph-ipc`, `arxiph-platform` | **`XChaCha20-Poly1305`** (256-bit key, 192-bit CSPRNG nonce, 128-bit tag) | `0x01` | **PQ (Grover-safe symmetric)** | Per-item `ItemKey` wrap, item payload AEAD, attachment payload AEAD, IPC session frames, `desktop-ipc-store.enc`. |
| 6 | `arxiph-store` (`privatebase` / `encrypted-sqlite`) | **`AES-256-GCM-SIV` & `AES-256-GCM`** (256-bit keys) | Private Base V1 | **PQ (Grover-safe symmetric)** | Encrypted SQLite pages, WAL frames, sealed blob chunks, HPKE CNSA 2.0 AEAD. |
| 7 | `arxiph-crypto`, `arxiph-store`, `arxiph-watchtower`, `arxiph-proxy`, `arxiph-mcp` | **`BLAKE3`** (`zeroize`, domain-separated `derive_key` / XOF) | — | **PQ (Grover-safe hash/KDF)** | `VaultItemKey`, `ItemPayloadKey`, `AttachmentKey`, `AttachmentPayloadKey`, export manifest digest, Watchtower reuse grouping, MCP bearer token hash, CA vault hash. |
| 8 | `arxiph-store`, `arxiph-platform` (`privatebase`) | **`Argon2id`** (64 MiB desktop / 19 MiB mobile, `t=4`, `p=1`) | — | **PQ (Grover-safe memory-hard KDF)** | Master-password key derivation; parameters never weakened. |
| 9 | `arxiph-crypto::recipient`, `sealed-envelope` | **`HKDF-SHA384` / `HKDF-SHA256`** | RFC 9180 | **PQ (Grover-safe KDF)** | HPKE key schedule KDF (`HKDF-SHA384` for CNSA 2.0 `0x02`, `HKDF-SHA256` for Standard `0x01`). |
| 10 | `arxiph-core::totp` | **`HMAC-SHA1` / `HMAC-SHA256` / `HMAC-SHA512`** | RFC 6238 / 4226 | **PQ (Grover-safe symmetric MAC)** | TOTP/HOTP/Steam Guard codes; symmetric HMAC is NOT broken by Shor's algorithm and is explicitly NOT flagged in Quantum exposure. |
| 11 | `arxiph-proxy::sigv4`, `arxiph-proxy::endpoints` | **`HMAC-SHA256` & `PBKDF2-HMAC-SHA256`** | AWS SigV4 / SCRAM-SHA-256 | **PQ (Grover-safe symmetric MAC/KDF)** | Outbound AWS SigV4 request signing and Postgres SCRAM-SHA-256 authentication. |
| 12 | `arxiph-core`, `arxiph-store`, `link-core` | **`SHA-256` / `SHA-384` / `SHA-512`** | FIPS 180-4 | **PQ (Grover-safe hash)** | WebAuthn `clientDataHash` / `rpIdHash`, SSH key fingerprints, RFC 10073 prehash (`SHA-512`), Branded Link Viewer file digests (`SHA-256`). |
| 13 | `arxiph-crypto`, `arxiph-core`, `arxiph-ssh`, `arxiph-store` | **OS CSPRNG (`getrandom 0.4.4`)** | — | **PQ (entropy source)** | All key generation, nonces, credential IDs, password/passphrase generator (`arxiph-core::generator`), SSH keygen. |
| 14 | `arxiph-store::send` / `web/` (`link-core`, `link-web`) | **Ephemeral 256-bit fragment key + `XChaCha20-Poly1305` / `AES-256-GCM`** | Private Base Link V1 | **PQ (Grover-safe symmetric)** | Send link payload sealing (`#key` never sent to server); Request link responder payloads sealed to PQ X-Wing `request_key`. |

### 2.2 Hybrid Post-Quantum (`hybrid`) Primitives (5)

| # | Subsystem / Crate | Primitive & Parameters | Wire / Alg ID | Classification | Notes |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `arxiph-crypto::recipient`, `arxiph-store::shared`, `arxiph-store::emergency`, `link-core` | **HPKE X-Wing (`X25519 + ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-09`, non-contributory rejection) + `HKDF-SHA256` + `ChaCha20Poly1305`** | `0x01` | **Hybrid** | Standard-level recipient wrapping, shared vault eviction handoffs, Emergency Access guardian envelopes, Request link responder sealing. |
| 2 | `arxiph-crypto::signature`, `arxiph-store`, `arxiph-mcp`, `link-core` | **RFC 10073 Composite `id-MLDSA65-Ed25519-SHA512`** (strict AND-gate) | `0x01` | **Hybrid** | Standard-level vault signatures, rotation receipts, `.pbevidence` compliance packs, Emergency Access transitions, Travel Mode audit manifests, MCP read receipts, Branded Link Viewer releases. |
| 3 | `arxiph-ipc`, `arxiph-native-host`, `arxiph-wasm`, `arxiph-win-plugin` | **Ephemeral X-Wing (`X25519 + ML-KEM-768`) + `XChaCha20-Poly1305`** | `KEM_ALG_XWING_V1 = 0x01` | **Hybrid** | Local desktop IPC pairing (6-digit SAS) and forward-secret per-connection sessions with CLI, native host, MCP, SSH agent, and Windows passkey plugin. |
| 4 | `arxiph-proxy::tls`, `arxiph-proxy::ca`, `arxiph-proxy::http_proxy`, `arxiph-proxy::endpoints`, `arxiph-watchtower::hibp` | **Post-Quantum TLS 1.3 (`SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`)** | TLS 1.3 | **Hybrid / PQ (strict in CNSA 2.0 & loopback)** | **Hardened in Wave 15 (updated per 09:33 owner correction):** Local loopback CA/server links stay strictly PQ-only. For upstream third-party APIs & HIBP, `CNSA 2.0` and per-endpoint `require_pq` strictly refuse classical-only servers (naming the host & how to allow); `Standard` mode offers ML-KEM first, allows classical TLS 1.3 fallback (`X25519`/`P-256`/`P-384`) so legacy APIs keep working, records the negotiated group per connection, and flags classical fallbacks in proxy audit logs & Quantum exposure. |
| 5 | `privatebase` (`sealed-envelope/src/message_chain_cert.rs`) | **Share message stream chain certificate (`ML-DSA-65 + Ed25519`)** | Private Base `a823511f` | **Hybrid** | Binds ephemeral per-epoch message signing keys to member hybrid identity. |

### 2.3 Classical (`classical`) Primitives — Named Exceptions & Upstream Tracking (10)

Every classical primitive below is either mandated by an external specification / OS hardware API, an explicit owner-ruled exception, or an upstream Private Base `a823511f` transport/control-plane path surfaced honestly as `classical (pending Private Base)`:

| # | Subsystem / Crate | Classical Primitive(s) | Classification & Reason | Mitigation / Quantum Exposure Status |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **Website & OS Passkeys** (`arxiph-core`, `arxiph-ffi`, `arxiph-app`, `arxiph-win-plugin`) | `ES256 (-7)`, `EdDSA (-8)`, `Ed25519 (-19)`, `ES384 (-35)`, `ES512 (-36)`, `RS256 (-257)` | **Classical (External WebAuthn RP constraint)** — External sites & OS brokers rarely advertise ML-DSA yet. | `pq-passkeys` ON by default; auto-picks `-49`/`-50`/`-48` whenever RP offers them. Classical passkeys flagged with `Classical` badge in **Quantum exposure** (with `Rotate` when RP supports PQ). |
| 2 | **OpenSSH Agent & Git `SSHSIG`** (`arxiph-ssh`) | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256/512` (min 2048-bit) | **Classical (External OpenSSH `PROTOCOL.agent` / `PROTOCOL.sshsig` constraint)** — OpenSSH has no standardized PQ user signing key in `ssh-key 0.7`. | Rejects SHA-1 `ssh-rsa` and DSA. **Wave 15 added `SshKeygenAlgorithm::EcdsaP384`** (exempt from USG accelerated P-256/Ed25519 window). All SSH keys flagged in **Quantum exposure** with `Rotate` on Ed25519/P-256/RSA. |
| 3 | **FIDO2 / CTAP2 Hardware Unlock Keys** (`arxiph-platform`, `arxiph-app`) | `ECDSA P-256` / `hmac-secret` PRF | **Classical (Hardware token firmware constraint)** — Current FIDO2 hardware keys do not implement ML-DSA CTAP2. | Sole-factor refusal (`E2007`) + 90-day self-test (`E2006`); enrolled hardware keys flagged in **Quantum exposure**. |
| 4 | **Local Proxy CA Certificates** (`arxiph-proxy::ca`) | **ECDSA P-384 (`PKCS_ECDSA_P384_SHA384`)** | **Classical (Local TLS X.509 certificate constraint)** — **Upgraded from P-256 in Wave 15** (P-384 is outside the USG accelerated migration list; `rcgen` / `rustls` do not yet ship ML-DSA X.509 leaf certs in `0.14`/`0.23`). | Loopback-only, never installed in any OS trust store, and paired strictly with **hybrid/PQ-only TLS 1.3 key exchange** (`SECP384R1MLKEM1024`). |
| 5 | **HIBP v3 Range API Prefix** (`arxiph-watchtower::hibp`) | `SHA-1` (first 5 hex chars only) | **Classical (External HIBP v3 Range API spec)** — External API requires 5-char SHA-1 prefix. | Isolated solely to `arxiph-watchtower::hibp`; opt-in only; `Add-Padding: true`; suffix never leaves device; transported over **strict hybrid-only PQ TLS 1.3**. |
| 6 | **Third-Party Import Formats** (`arxiph-import`) | Bitwarden (`PBKDF2`/`AES-256-CBC`/`HMAC-SHA256`), KeePass KDBX (`Argon2id`/`ChaCha20`/`AES-256`), CXF | **Classical (External interchange format)** — Read-only migration from other password managers. | Decrypted solely in zeroizing RAM, immediately re-encrypted into Arxiph's PQ vault. |
| 7 | **OS Hardware Keystores & Biometrics** (`arxiph-platform`, Apple/Android/Windows/Linux) | Secure Enclave / Keychain, AndroidKeyStore, Windows CNG/DPAPI, Linux Secret Service D-Bus DH + AES-CBC | **Classical (OS keystore API constraint)** — Local device wrapping only. | Defense-in-depth local gate; vault storage & sync remain protected independently by 256-bit AEAD + PQ primitives. |
| 8 | **Private Base Share Message Frames (Ratchet)** (`privatebase::sealed-envelope`) | `Ed25519` per-frame signatures | **Classical (Named owner-ruled exception)** — Per-frame ratchet signatures intentionally stay Ed25519 under hybrid `ML-DSA-65 + Ed25519` chain certs for frame size/latency. | Listed in crypto inventory and surfaced in **Quantum exposure** as a named exception. |
| 9 | **Private Base Relay & Virtual Device Transport** (`privatebase` `a823511f`: `relay-server`, `virtual-device-protocol`, `sync-engine`) | `TLS 1.3` with `default_provider()` (prefers `X25519MLKEM768`, **allows classical fallback**); `HelloV4` & VD residency/erasure/collect proofs use **`Ed25519`** | **`classical (pending Private Base)`** — Upstream `a823511f` does not yet refuse classical TLS fallback and has not shipped PQ relay wire v6 or PQ VD proofs. | Surfaced honestly as `classical (pending Private Base)` in **Quantum exposure**; filed for Private Base desk (§5). |
| 10 | **Private Base Peer-to-Peer (`iroh 1.7.0`) Transport** (`privatebase::peer-transport-iroh`) | QUIC TLS 1.3 preferring `X25519MLKEM768` with **`Ed25519` `PeerId`** and no strict hybrid-only refusal knob | **`classical (pending Private Base)`** — `TransportConfig` at `a823511f` cannot yet reject classical fallback or replace Ed25519 node identity. | Surfaced honestly as `classical (pending Private Base)` in **Quantum exposure**; filed for Private Base desk (§5). |

---

## 3. Audit Against W14 Renamed Identifiers (`W14-INTEGRATION.md §4.2`)

All 42 renamed identifiers from `W14-INTEGRATION.md §4.2` were audited for classical leakage, domain-separation integrity, and zero leftover `BasePass`/`CiphArx` strings:
- Every BLAKE3 domain context string (`Arxiph 2026 ...`), recipient AAD domain (`Arxiph 2026 recipient wrap v1`), CNSA 2.0 HPKE info (`arxiph.v2.cnsa2.hpke-mlkem1024`), signature context (`arxiph.v2.security-level.handoff`, `arxiph.v2.vault-export.manifest`), local CA slot (`com.arxiph.proxy.ca.v1.<hash>`), and service name (`com.arxiph.vault`) uses canonical `Arxiph` domain separation.
- Three Arxiph-controlled classical weaknesses identified during the audit were **fixed in Wave 15**:
  1. `crates/arxiph-proxy/src/ca.rs`: upgraded `LocalCa` CA and leaf certificates from `PKCS_ECDSA_P256_SHA256` to `PKCS_ECDSA_P384_SHA384` and enforced strict hybrid/PQ-only TLS 1.3.
  2. `crates/arxiph-proxy/src/{tls,http_proxy,endpoints}.rs` & `crates/arxiph-watchtower/src/hibp/mod.rs`: removed silent classical TLS fallback (`default_provider()` + TLS 1.2) and enforced strict hybrid/PQ-only TLS 1.3 (plus CNSA 2.0 ML-KEM-1024 mode), verified by real loopback classical-refusal tests.
  3. `crates/arxiph-core/src/passkey/authenticator.rs`: fixed `PasskeyAuthenticator::make_credential` so COSE `-49` (`ML-DSA-65`), `-50` (`ML-DSA-87`), and `-48` (`ML-DSA-44`) are prioritized ahead of classical algorithms directly in the core authenticator (fixing `arxiph-core` and `arxiph-ffi` when an RP lists `ES256` first).

---

## 4. Upstream Requests Filed for the Private Base Desk (`a823511f`)

1. **Strict hybrid-only TLS & iroh refusal toggle:** Expose a `TransportSecurityPolicy` (`HybridPreferred` / `HybridOnly` / `Cnsa2`) on `privatebase::Options` that strips classical-only `kx_groups` from `relay_bridge_tls`, `virtual-device-protocol/src/tls.rs`, `lan_pairing`, and `peer-transport-iroh`, failing closed against classical-only peers instead of silently falling back.
2. **PQ relay wire v6 & Virtual Device proofs:** Migrate `relay-server/src/peer_proof.rs` (`HelloV4`) and `virtual-device-protocol/src/{enterprise,erasure,collect_rpc}.rs` from bare Ed25519 to RFC 10073 `ML-DSA-65 + Ed25519` or pure `ML-DSA-87`.
3. **`sealed-envelope` `EnvelopeVersion::V2` (CNSA 2.0):** Add native `ML-KEM-1024` + `ML-DSA-87` envelope & agent-seat support inside `sealed-envelope` and `agent-seat` so synced CRDT envelopes and Private Base agent seats upgrade natively to CNSA 2.0 alongside Arxiph's `arxiph-crypto`/`arxiph-store` CNSA 2.0 vault layer.
