# Arxiph External Security Audit Brief

**Product:** Arxiph (fully local, zero-server post-quantum password manager built on Private Base)  
**Pinned SDKs:** `BaseDatum/privatebase` @ `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864`; `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`  
**Audience:** Independent cryptography & application security auditors

---

## 1. Audit Scope & Architecture Boundaries

Arxiph ships **no backend server, custom relay, or hosted API**. All encrypted sync, storage, sharing, and agent-seat primitives come from Private Base's client SDK crates (`privatebase`, `sealed-envelope`, `device-keys`, `encrypted-sqlite`, `link-core`, `agent-seat`, `evidence-verify`).

### In-Scope Components
1. **Cryptographic Core (`crates/arxiph-crypto`)**: `#![forbid(unsafe_code)]`, `wasm32`-clean. Key hierarchy (`VaultKey` -> `VaultItemKey` -> `ItemKey` -> `ItemPayloadKey`/`AttachmentKey`), fixed-width big-endian AAD layouts, CNSA 2.0 (`ML-KEM-1024` `0x02`, `ML-DSA-87` `0x12`), Standard hybrid (`X-Wing` `0x01`, RFC 10073 `ML-DSA-65 + Ed25519` `0x01`), secret redaction & `ZeroizeOnDrop`.
2. **Encrypted Persistence & Security Levels (`crates/arxiph-store`)**: `#![forbid(unsafe_code)]`. 14-table CRDT SQLite schema, secret columns, key-evicting lock (`LockScope::WholeDatabase` + `ReceiveAndPark`), CNSA 2.0 default-on vault security levels, incompatible participant refusal, item re-wrapping, signed exports, shared-vault RBAC & post-eviction rotation, Emergency Access, Travel Mode zero-tombstone purge, Sends & Requests.
3. **Passkeys, TOTP & Core Domain (`crates/arxiph-core`)**: `#![forbid(unsafe_code)]`, `wasm32`-clean. WebAuthn / CTAP2 authenticator (`passkey-authenticator` + `passkey-crypto`) with default-on `pq-passkeys` prioritizing `ML-DSA-65 (-49)` / `ML-DSA-87 (-50)` / `ML-DSA-44 (-48)` ahead of classical algorithms, WebAuthn PRF, monotone `sign_count`, RP ID PSL validation.
4. **Strict Hybrid-Only Transport & Agent Data Plane (`crates/arxiph-proxy`, `crates/arxiph-watchtower`)**: `#![forbid(unsafe_code)]`. TLS 1.3 PQ-only providers (`Standard` hybrid-only & `CNSA 2.0` ML-KEM-1024-only) refusing classical-only peers; loopback-only ECDSA P-384 `LocalCa` never added to any OS trust store; selective MITM secret injection with host-binding (`403` on mismatch), response scrubbing, AWS SigV4 re-signing, Postgres/Redis/mTLS local endpoints; offline Watchtower + Quantum exposure + opt-in padded HIBP k-anonymity client.
5. **Local IPC, SSH Agent, MCP Server & Native Messaging (`crates/arxiph-ipc`, `arxiph-ssh`, `arxiph-agent`, `arxiph-mcp`, `arxiph-native-host`)**: All `#![forbid(unsafe_code)]`. Ephemeral X-Wing + `XChaCha20-Poly1305` IPC with OS peer UID/SID verification, 6-digit SAS pairing, per-use owner approval modals, loopback-only `rmcp` server (`DenyAllApprover` default), transient zeroizing SSH signing (no SHA-1 `ssh-rsa`, no DSA, P-384 keygen).
6. **OS/FFI Boundary Crates (`crates/arxiph-platform`, `crates/arxiph-ffi`, `crates/arxiph-win-plugin`)**: Scoped `#![deny(unsafe_code)]` with documented `// SAFETY:` comments, process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `PT_DENY_ATTACH`), M22 Passkey PRF sole-factor refusal (`E2007`) and 90-day self-test (`E2006`), mobile AutoFill 30 MiB RSS boundary, Windows CTAP2 CBOR parser.
7. **Desktop UI, Browser Extension & Web Portals (`crates/arxiph-app`, `extension/`, `web/`)**: `#![forbid(unsafe_code)]` Rune UI (`ZeroizingVaultState`, concealed clipboard auto-clear, Quantum exposure view, CNSA 2.0 settings), MV3 zero-secret content scripts with Closed Shadow DOM, cross-origin iframe fill refusal, signed Branded Link Viewer portal (`link.arxiph.com`).
8. **Untrusted Import Parsers (`crates/arxiph-import`, `fuzz/`)**: 12 inbound parsers, ZIP-bomb guards, RAM-only zeroizing parse buffers, libFuzzer targets.

### Explicitly Out of Scope (Upstream / External)
- Private Base server-side relay/VD binaries (audited under Private Base's own audit; Arxiph tracks `a823511f` transport gaps honestly in `lane-reports/W15-INVENTORY.md §4`).
- OS kernel / hardware keystore firmware internals (Secure Enclave, AndroidKeyStore, Windows CNG/TPM, FIDO2 token firmware).

---

## 2. Core Threat Model & Security Invariants

Full threat boundaries are documented in [docs/threat-model.md](threat-model.md) and [docs/security/threat-model.md](security/threat-model.md). Auditors should focus verification on these non-negotiable invariants:

1. **No algorithm downgrade:**
   - Unknown `alg_id` bytes fail closed (`CryptoError::UnsupportedAlgorithm`).
   - Standard (`0x01`) keys cannot unwrap CNSA 2.0 (`0x02`) envelopes or verify CNSA 2.0 (`0x12`) signatures, and vice versa.
   - Controlled TLS 1.3 clients/servers (`arxiph-proxy`, `arxiph-watchtower`) contain zero classical-only `kx_groups` and refuse TLS 1.2 and classical-only TLS 1.3 peers.
   - `PasskeyAuthenticator::make_credential` selects `ML-DSA-65 (-49)` over `ES256 (-7)` even when the RP orders `-7` first.
2. **Vault level enforcement & atomic re-wrapping:**
   - New vaults default to `SecurityLevel::Cnsa2` (`cnsa_2_0`).
   - Shared vaults converge to the stricter level (`cnsa_2_0` outranks `standard` in `vault_meta` CRDT `RankTable`).
   - `ArxiphVault::set_security_level` refuses to mutate any row if any enrolled device, agent seat, or member cannot satisfy the target level, and rolls back on write error.
3. **Zero secret leakage:**
   - No plaintext secrets, keys, passphrases, or TOTP seeds in `Debug`/`Display`, logs, `activity_events`, MCP responses without owner approval, proxy audit trails, or UI snapshots.
   - `VaultKey`, `VaultItemKey`, `ItemKey`, `RecipientSecretKey`, `VaultSigningKey`, `SecretString`, `SecretBytes`, and `ZeroizingVaultState` zeroize on drop / lock.
4. **Trust-store & host isolation:**
   - `LocalCa` never mutates macOS Keychain, Linux CA stores, or Windows `certutil` — exported only as a public PEM for per-tool env vars.
   - `arxiph-proxy` rejects host-mismatched `cx://` references (`403 Forbidden`) and scrubs injected secrets from responses.
   - `arxiph-mcp` refuses non-loopback bind addresses unconditionally.

---

## 3. Exact Verification Commands & Test Targets

All tests run hermetically on loopback with zero external network calls and zero access to the developer's OS keychain (`ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off`):

```bash
# Workspace typecheck, lint (warnings denied), and formatting
cargo check --workspace --all-targets
cargo clippy -p arxiph-app -p arxiph-core -p arxiph-store -p arxiph-ffi \
  -p arxiph-mcp -p arxiph-platform -p arxiph-proxy -p arxiph-cli \
  -p arxiph-crypto -p arxiph-watchtower -p arxiph-ssh --all-targets -- -D warnings
cargo fmt --all -- --check

# Full Rust test suite (cryptography, CNSA 2.0, PQ passkeys, PQ TLS refusal, IPC, proxy, SSH, UI)
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null

# High-value targeted security suites
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test -p arxiph-crypto --test cnsa_profile --test proptest_crypto < /dev/null
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test -p arxiph-store --test cnsa_security_level --test emergency_access --test travel_mode < /dev/null
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test -p arxiph-core --test pq_passkey_default < /dev/null
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test -p arxiph-proxy --test pq_transport --test agent_secrets_e2e < /dev/null
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test -p arxiph-watchtower --test hibp_pq_tls --test quantum_exposure < /dev/null
ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test -p arxiph-app --test quantum_exposure_ui --test ipc_hardening < /dev/null

# Browser extension & web portals
(cd extension && npm run typecheck && npm test && npm run build)
(cd web && npm run typecheck && npm test && npm run build)
```

---

## 4. Specific Questions & Attack Scenarios for Auditors

1. **CNSA 2.0 HPKE & ML-DSA-87 wire framing (`crates/arxiph-crypto/src/{recipient,signature}.rs`, `crates/arxiph-store/src/security_level.rs`):** Verify canonical transcript framing (length-prefixed fields, domain separation, `alg_id` binding inside AAD / ML-DSA context) prevents cross-context, cross-level, or cross-vault substitution attacks.
2. **Level-change rollback & CRDT merge safety (`crates/arxiph-store/src/{schema,security_level}.rs`):** Verify `set_security_level` cannot leave mixed `key_version` / `vault_meta` state on partial SQLite failures, and verify `RankTable(["standard", "cnsa_2_0"])` cannot be downgraded by a stale synced peer.
3. **Strict hybrid-only TLS enforcement (`crates/arxiph-proxy/src/tls.rs`, `crates/arxiph-watchtower/src/hibp/mod.rs`):** Attempt TLS 1.2 downgrade, classical-only `X25519`/`P-256` downgrade, and `X25519MLKEM768` downgrade against a CNSA 2.0 client.
4. **Proxy secret injection & response scrubbing (`crates/arxiph-proxy/src/{http_proxy,scrub,endpoints}.rs`):** Attempt host-header smuggling, redirect-based exfiltration, chunked-encoding boundary splits across secret scrubbing, and cross-protocol smuggling on Postgres/Redis/mTLS loopback endpoints.
5. **Passkey origin / RP ID & algorithm negotiation (`crates/arxiph-core/src/passkey/`, `crates/arxiph-win-plugin/src/ctap.rs`, `extension/src/content/passkey_hook.ts`):** Test PSL edge cases, cross-origin iframe activation spoofing, malformed CBOR depth/trailing-byte attacks, and `pubKeyCredParams` downgrade attempts.
6. **Lock-boundary memory eviction & IPC race conditions (`crates/arxiph-app/src/desktop/ipc_server.rs`, `crates/arxiph-mcp/src/approval.rs`):** Race `IpcRequest::Lock` against in-flight approval prompts, concurrent MCP field disclosures, and SSH agent sign approvals.
7. **Import parser DoS & memory exhaustion (`crates/arxiph-import/`, `fuzz/`):** Run libFuzzer harnesses over malformed ZIP/KDBX/Bitwarden/1Password/CXF payloads to verify bounded allocations and error-path zeroization.
