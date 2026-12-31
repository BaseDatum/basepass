<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Wave 15 Integration Report — Post-Quantum Hardening

- **Date:** 2026-12-31
- **Branch / Worktree:** `w15` (`/Users/sky/Develop/skymoore/cipharx-w15`), base `origin/main` @ `3a36955` (W14 at `ef09c59`)
- **Pinned `BaseDatum/privatebase`:** `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864` (`a823511f`, uniform across all 12 workspace crates + `fuzz/Cargo.toml`)
- **Pinned `anomalyco/rune`:** `9f5126a8ce8e92dda7b061b36487900e30b3219a` (isolated to `arxiph-app` and `arxiph-theme`)
- **Keychain / Isolation Hygiene:** Every test, CLI run, and headless `--snap` render executed with `ARXIPH_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, and isolated temp `ARXIPH_DATA_DIR` / `HOME` (for app snaps). Zero touches to owner login/iCloud keychains, OS trust stores, or real tool configs.

---

## 1. Per-Item Implementation & Verification Summary

### (a) Re-pin Private Base to `a823511f` — **DONE & PUSHED (`cee76d7`)**
- Updated all 12 `BaseDatum/privatebase.git` crate pins in root `Cargo.toml` and `fuzz/Cargo.toml` from `ca2c17ea` to `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864` (share message streams / ratchet).
- Verified clean build, `cargo fmt --check`, `cargo clippy ... -D warnings`, full `cargo test --workspace` (105 suites, 677 passed, 0 failed, 1 pre-existing ignored), `extension` (25 passed), and `web` (11 passed).
- Committed as `cee76d7` and fast-forward pushed to `origin/main` (`3a36955..cee76d7`).

### (b) Full Cryptography Inventory — **DONE**
- Walked every crate under `crates/` and the pinned `BaseDatum/privatebase@a823511f` checkout (`sealed-envelope`, `privatebase`, `privatebase-sync-engine`, `device-keys`, `agent-seat`, `link-core`, `evidence-verify`, `peer-transport-iroh`, `relay-server`, `virtual-device-protocol`), starting from the 42 renamed identifiers in `lane-reports/W14-INTEGRATION.md §4.2` and extending `docs/threat-model.md §12` and `docs/security/threat-model.md §2.4`.
- **Outputs:**
  - `lane-reports/W15-INVENTORY.md` (engineering inventory with file:line citations and Private Base desk requests)
  - `docs/crypto-inventory.md` (public list for `arxiph.com/security`)
  - Extended `docs/threat-model.md §12` and `docs/security/threat-model.md §2.4`
- **Counts (29 inventoried primitives total):**
  - **Post-Quantum (PQ): 14** — ML-KEM-1024 HPKE (`0x02`), ML-DSA-87 (`0x12`), PQ WebAuthn passkeys (`-49`/`-50`/`-48`), TLS 1.3 CNSA 2.0 (`SECP384R1MLKEM1024`/`MLKEM1024` + `TLS13_AES_256_GCM_SHA384`), `XChaCha20-Poly1305`, `AES-256-GCM(-SIV)`, `BLAKE3`, `Argon2id`, `HKDF-SHA384/256`, `HMAC-SHA1/256/512` (TOTP/HOTP, symmetric), `HMAC-SHA256`/`PBKDF2-HMAC-SHA256` (SigV4/SCRAM, symmetric), `SHA-256/384/512`, OS CSPRNG (`getrandom`), Send ephemeral 256-bit fragment encryption.
  - **Hybrid (PQ + Classical): 5** — HPKE X-Wing (`0x01`, `X25519 + ML-KEM-768`), RFC 10073 `ML-DSA-65 + Ed25519` (`0x01`), Local desktop IPC X-Wing (`0x01`), Strict hybrid-only TLS 1.3 (`arxiph-proxy` + `arxiph-watchtower`), Private Base share message stream chain certificates (`ML-DSA-65 + Ed25519`).
  - **Classical (10 total — 0 unexplained in Arxiph):**
    1. Legacy website passkeys (`ES256`/`EdDSA`/`Ed25519`/`ES384`/`ES512`/`RS256`, RP-mandated when site does not offer ML-DSA)
    2. OpenSSH user keys (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, RFC 8332 `rsa-sha2-256/512`; `EcdsaP384` keygen added)
    3. FIDO2 / CTAP2 hardware unlock keys (`ECDSA P-256`)
    4. `LocalCa` loopback X.509 certificates (`arxiph-proxy`, upgraded P-256 → **ECDSA P-384**, paired with strict PQ TLS 1.3 KX)
    5. HIBP v3 Range API 5-char `SHA-1` prefix (API-mandated, isolated to `arxiph-watchtower::hibp`, over strict PQ TLS 1.3)
    6. Third-party import formats (Bitwarden EncString v2, KDBX4, 1PUX, Proton, Dashlane, CXF — RAM-only migration into PQ vault)
    7. OS hardware keystores (Apple Secure Enclave/Keychain, Android KeyStore, Windows Hello/CNG, Linux Secret Service)
    8. Private Base share message ratchet per-frame `Ed25519` (`MESSAGE_FRAME_SIG_LEN = 64` — **named exception by owner ruling**)
    9. Private Base relay & Virtual Device transport at `a823511f` (**`classical (pending Private Base)`**)
    10. Private Base peer-to-peer `iroh 1.7.0` transport at `a823511f` (**`classical (pending Private Base)`**)
- **Zero unexplained classical-only paths remain in Arxiph.**

### (c) CNSA 2.0 Vault Security Level — **DONE (`645671e`)**
- Added `hpke 0.15.3` and `ml-dsa 0.1.3` to root `[workspace.dependencies]` (exact version alignment with `privatebase@a823511f`) and `crates/arxiph-crypto/Cargo.toml`.
- Added `crates/arxiph-crypto/src/profile.rs`: `SecurityLevel::{Standard, Cnsa2}` with **`#[default] Cnsa2`** (new vaults default to CNSA 2.0 per binding owner ruling).
- Extended `crates/arxiph-crypto/src/recipient.rs` with `RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm = 0x02` (pure FIPS 203 `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM`, 1,568 B pk/enc, 64 B seed). Existing X-Wing `0x01` preserved.
- Extended `crates/arxiph-crypto/src/signature.rs` with `SignatureAlgorithm::MlDsa87 = 0x12` (pure FIPS 204 `ML-DSA-87`, 2,592 B verifying key, 4,627 B signature) and level-polymorphic `VaultSigningKey` / `VaultVerifyingKey` / `VaultSignature` / `sign_vault` / `verify_vault`. Existing RFC 10073 `ML-DSA-65 + Ed25519` `0x01` preserved.
- Added `vault_meta.security_level TEXT NOT NULL DEFAULT 'cnsa_2_0'` with `ColumnMergeRule::Ranked(["standard", "cnsa_2_0"])` (shared vaults monotonically converge to the stricter level) and idempotent `ALTER TABLE` fallback in `crates/arxiph-store/src/schema.rs`.
- Implemented `crates/arxiph-store/src/security_level.rs`:
  - `ArxiphVault::set_security_level(...)`: validates every enrolled device, agent seat, and shared-vault member; refuses with `StoreError::IncompatibleParticipants` listing every blocking participant by label and ID until re-enrolled; on acceptance rotates `VaultItemKey`, re-wraps all items, seals `0x02`/`0x12` attested `VaultKeyHandoffEnvelope`s, updates `vault_meta.security_level`, and logs `ActivityAction::SecurityLevelChanged` (metadata-only, zero secret leakage).
  - `ArxiphVault::export_signed_manifest(...)` & `verify_signed_export(...)`: signed manifest carrying `alg_id = 0x12` in CNSA 2.0 mode (`0x01` in Standard), rejecting mismatched level signers and tampering.
  - `probe_private_base_pq_posture()`: live compile/runtime probe over pinned `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN` (and documented re-pin wiring hooks for relay wire v6 and iroh strict PQ transport).
- Added `SshKeygenAlgorithm::EcdsaP384` in `crates/arxiph-ssh/src/keys.rs` (and detail view selector) so users can rotate away from Ed25519/P-256 while awaiting standardized PQ OpenSSH user keys.
- **Root cause found & fixed:** Initial `set_security_level` created the async `record_activity` future without polling it; fixed by calling synchronous `crate::activity::record_activity(self, &event)?`, verified in `cnsa_security_level.rs`.
- **Tests:** `arxiph-crypto` (27 passed: 19 unit + 2 `cnsa_profile` + 6 proptest), `arxiph-store --test cnsa_security_level` (4 passed), `arxiph-ssh` (11 passed).

### (d) Post-Quantum Passkeys Default ON — **DONE (`fa78178`)**
- **Root cause found & fixed:** While `pq-passkeys` was enabled by default and `ipc_server.rs` sorted `-49`/`-48` first, `PasskeyAuthenticator::make_credential` in `crates/arxiph-core/src/passkey/authenticator.rs` forwarded `request.pub_key_cred_params` in RP order. When a Relying Party advertised `[ES256 (-7), ML-DSA-65 (-49)]`, direct callers (`arxiph-core`, `arxiph-ffi`, unit tests) selected classical `ES256` instead of `ML-DSA-65`.
- Fixed directly in `PasskeyAuthenticator::make_credential` by prioritizing `ML-DSA-65 (-49)` → `ML-DSA-87 (-50)` → `ML-DSA-44 (-48)` ahead of classical COSE algorithms regardless of RP order, and added `PasskeyAlgorithm::MlDsa87` to `default_algorithms()`. Every stored passkey records its exact `PasskeyAlgorithm`.
- **Tests:** `crates/arxiph-core/tests/pq_passkey_default.rs` (2 passed: picks `-49` when RP lists `-7` before `-49`, falls back to `-7` when RP offers only classical, and records algorithm on `StoredPasskey`).

### (e) Post-Quantum TLS 1.3 Transport (with 09:33 Owner Correction Applied) — **DONE**
- Added `crates/arxiph-proxy/src/tls.rs` (`UpstreamTlsPolicy::{StandardPreferPq, StrictHybridPq, Cnsa2Strict}`, `upstream_crypto_provider`, `upstream_client_config`, `pq_crypto_provider`, `pq_server_config`, `format_upstream_tls_error`, `named_group_label`, `is_pq_kx_group`, `is_cnsa2_kx_group`):
  - **Local loopback CA/server (`LocalCa` + `pq_server_config`):** Upgraded `LocalCa` (`crates/arxiph-proxy/src/ca.rs`) from `PKCS_ECDSA_P256_SHA256` to **`PKCS_ECDSA_P384_SHA384`** and keeps the loopback link between Arxiph and local agents **strictly PQ-only TLS 1.3** (refusing classical-only clients).
  - **Upstream TLS (`arxiph-proxy` HTTP proxy, mTLS/Postgres/Redis endpoints, and `arxiph-watchtower` HIBP):**
    - **`SecurityLevel::Standard` (`require_pq = false`):** Per the 09:33 owner correction (so third-party agent APIs without ML-KEM keep working), offers hybrid/PQ ML-KEM groups **first** (`SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`) and allows classical TLS 1.3 fallback (`X25519`, `secp256r1`, `secp384r1`). Records the exact negotiated `NamedGroup` per connection (`PolicyEngine::record_negotiated_tls` / `HibpClient::last_tls_observation()`), logs a `tracing::warn!`, records `ProxyAuditAction::ClassicalTlsFallback` (`proxy_classical_tls`), and surfaces classical upstream hosts in **Quantum exposure** (`QuantumExposureKind::ClassicalUpstreamTls`).
    - **Per-endpoint `require_pq = true` (under Standard):** Supported on `OutboundProxyConfig::require_pq_hosts`, `ProtocolEndpointConfig::require_pq`, and `HibpConfig::require_pq`; refuses classical-only upstream servers with a clear error naming the host and how to disable `require_pq`, recording `ProxyAuditAction::BlockedClassicalTls`.
    - **`SecurityLevel::Cnsa2`:** Strictly enforces `SECP384R1MLKEM1024` / `MLKEM1024` + `TLS13_AES_256_GCM_SHA384` and refuses classical-only (and `X25519MLKEM768`-only) upstream servers with an actionable error naming the host and how to switch the vault Security level to Standard.
- **What the transport check does at `a823511f`:**
  - Local loopback agent links (`LocalCa` / `pq_server_config`) stay PQ-only and refuse classical-only clients.
  - Upstream proxy & HIBP connections in `Standard` mode prefer ML-KEM hybrid groups, allow classical TLS 1.3 fallback for legacy servers, record the negotiated group per connection, and flag classical fallbacks in proxy audit logs and Quantum exposure; `CNSA 2.0` and per-endpoint `require_pq` strictly refuse classical-only upstream peers with host + remediation instructions.
  - Private Base's relay, Virtual Device, and `iroh` transports at `a823511f` still permit classical TLS fallback (`default_provider()`) and Ed25519 `HelloV4`/VD/`PeerId` proofs; Arxiph probes capabilities via `arxiph_store::probe_private_base_pq_posture()`, warns rather than breaking sync today, and displays them honestly as **`classical (pending Private Base)`** in Quantum exposure.
- **Tests:** `crates/arxiph-proxy/tests/pq_transport.rs` (end-to-end Standard+classical connects & flags warning/audit/observations; Standard+`require_pq` refuses naming host & remediation; CNSA 2.0+classical refuses naming host & remediation; CNSA 2.0+ML-KEM-768 refuses; CNSA 2.0+ML-KEM-1024 succeeds; local loopback CA stays PQ-only) and `crates/arxiph-watchtower/tests/hibp_pq_tls.rs` (Standard+classical connects & sets `used_classical_tls() == true`; Standard+`require_pq` refuses; CNSA 2.0+classical refuses naming host & remediation; Standard+`X25519MLKEM768` & CNSA 2.0+`SECP384R1MLKEM1024` succeed with `used_classical_tls() == false`).

### (f) Quantum Exposure Section & CNSA 2.0 Settings UI — **DONE (`3685611`)**
- Implemented offline `crates/arxiph-watchtower/src/offline/quantum.rs` (`audit_quantum_exposure`, `audit_quantum_exposure_with_capabilities`, `PrivateBasePqCapabilities`, `private_base_platform_exceptions_for`) with exact binding copy constants:
  - Section title: `Quantum exposure`
  - Badge: `Classical`
  - Tooltip: `This key uses an algorithm the US Government has asked to migrate away from. Arxiph can't change it until the site or device supports a post-quantum option.`
  - Empty state: `Nothing in this vault depends on classical public-key cryptography.`
  - Pending transport label: `classical (pending Private Base)`
- Flags classical passkeys, OpenSSH keys, and FIDO2 hardware keys with `Rotate` action when a stronger/PQ option exists; explicitly skips TOTP/HMAC secrets, symmetric items, and `ML-DSA-{44,65,87}` passkeys; surfaces Private Base ratchet Ed25519 named exception and `"classical (pending Private Base)"` transport rows driven by `arxiph_store::probe_private_base_pq_posture()`.
- Mounted reusable `quantum_exposure_card` in both Watchtower (right-hand inspector on desktop/tablet; right below score card on phone) and `Settings › Security` alongside the new **Post-Quantum Security Level** card (`Standard` vs `CNSA 2.0` segmented picker, active suite summary, and incompatible-participant refusal callout).
- **Rune UI compliance:** Zero raw hex colors (100% Kit / `ArxiphExt` tokens), zero paint layers inside scrollers, `strict_keys(true)` verified across all 60 scenes in 4 contrast modes + 2x text scale + desktop/tablet/phone breakpoints.
- **Root causes found & fixed during testing & visual QA:**
  1. Initial Watchtower placement at the bottom of the narrower left column clipped items and pushed `Quantum exposure` off-screen on tablet/phone; moved to `inspector_view` (desktop/tablet right pane) and directly below `compact_hero_score_card` on phone (`tablet_main_view` avoids duplicate Rune keys on tablet).
  2. Compact Settings tab was previously labeled `Lock` instead of `Security`; renamed to `Security`.
  3. Blocked refusal callout spelling (`Re-enrol` vs `re-enrolled`) standardized to `Re-enrollment required for CNSA 2.0` with bulleted participant rows; segmented control capped at `232 pt` width instead of stretching full tablet width.
  4. Adding the new cards at the top of `Settings › Security` moved `settings/prf-enroll-btn` and `recovery-center/prepare-kit-btn` below the initial desktop scroll fold in `onboarding_flow.rs`; updated both tests to call `tx.scroll_into_view(...)` (matching `owner_feedback_regression.rs`).
  5. Updated `e2e_desktop_rune.rs` expected scene list from 53 to 60 scenes so all 7 new scenes are verified across all 4 contrast modes.
- **Tests:** `crates/arxiph-watchtower/tests/quantum_exposure.rs` (4 passed), `crates/arxiph-app/tests/quantum_exposure_ui.rs` (2 passed, 21 breakpoint renders), `crates/arxiph-app/tests/e2e_desktop_rune.rs` (9 passed, 60 scenes × 4 contrast modes), `crates/arxiph-app/tests/onboarding_flow.rs` (14 passed).

### (g) Public Crypto List & External Audit Brief — **DONE**
- Wrote `docs/crypto-inventory.md` (`arxiph.com/security` public cryptography reference).
- Wrote `docs/audit-brief.md` (external security audit scope, threat model summary, priority test cases, out-of-scope items, and verification commands).
- Extended `docs/threat-model.md §12` and `docs/security/threat-model.md §2.4` with the `a823511f` pin, CNSA 2.0 defaults, strict hybrid-only TLS 1.3, P-384 `LocalCa`, and pending Private Base entries.

---

## 2. Final Verification Gate Results

| Check | Command | Result |
| :--- | :--- | :--- |
| Formatting | `cargo fmt --all -- --check` | **PASS** (0 diffs) |
| Workspace Check | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** |
| Workspace Clippy | `CARGO_BUILD_JOBS=4 cargo clippy -p arxiph-app -p arxiph-core -p arxiph-store -p arxiph-ffi -p arxiph-mcp -p arxiph-platform -p arxiph-proxy -p arxiph-cli -p arxiph-crypto -p arxiph-watchtower -p arxiph-ssh --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Rust Tests | `CARGO_BUILD_JOBS=4 ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **PASS** — **112 suites, 697 passed, 0 failed, 1 ignored** *(pre-existing `arxiph-platform::unlock::adapters::tests::desktop_adapters_throwaway_keychain_smoke`, explicitly requires `ARXIPH_KEYSTORE=throwaway:<path>`)* |
| Browser Extension | `cd extension && npm run typecheck && npm test && npm run build` | **PASS** — **6 suites, 25 passed, 0 failed**; built `dist/{chrome,firefox,edge,safari}` |
| Web Portals | `cd web && npm run typecheck && npm test && npm run build` | **PASS** — **3 suites, 11 passed, 0 failed**; built `dist/{send,request}` |

---

## 3. Visual QA Snaps (`lane-reports/w15-snaps/`)

All 16 headless `--snap` PNGs rendered via `arxiph-app --features tooling` with `ARXIPH_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, and isolated temp `HOME` / `ARXIPH_DATA_DIR`, and visually inspected in two rounds (initial QA + post-fix re-verification):

- `lane-reports/w15-snaps/settings-security-cnsa-dark-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/settings-security-cnsa-light-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/settings-security-cnsa-dark-tablet.png` (834×900) — Pass
- `lane-reports/w15-snaps/settings-security-cnsa-dark-phone.png` (390×844) — Pass
- `lane-reports/w15-snaps/settings-security-blocked-dark-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/settings-security-blocked-dark-phone.png` (390×844) — Pass
- `lane-reports/w15-snaps/quantum-exposure-dark-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/quantum-exposure-light-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/quantum-exposure-dark-tablet.png` (834×900) — Pass
- `lane-reports/w15-snaps/quantum-exposure-dark-phone.png` (390×844) — Pass
- `lane-reports/w15-snaps/quantum-exposure-empty-dark-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/quantum-exposure-empty-light-desktop.png` (1280×960) — Pass
- `lane-reports/w15-snaps/settings-agents-connect-desktop.png` (1280×900) — Pass
- `lane-reports/w15-snaps/agent-secret-approval-desktop.png` (1280×900) — Pass
- `lane-reports/w15-snaps/sync-invite-qr-desktop.png` (1280×900) — Pass (QR centered, uniform quiet zone, invite concealed)
- `lane-reports/w15-snaps/workspace-audit-proxy-desktop.png` (1280×900) — Pass (`Signature` & `Payload` cleanly stacked; zero secrets)

---

## 4. Private Base Re-Pin Checklist (Next Wave)

Per the binding 2026-12-31 08:35 ruling, every `"classical (pending Private Base)"` path is driven by `arxiph_store::probe_private_base_pq_posture()` and `arxiph_watchtower::PrivateBasePqCapabilities` rather than a hard-coded UI list. When Private Base lands these upstream features, re-pin `BaseDatum/privatebase` in root `Cargo.toml` and `fuzz/Cargo.toml` and check off each row:

| # | Pending Item | Expected Private Base API / Feature | Arxiph Consumer File(s) | Proving Test(s) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Relay & Virtual Device strict hybrid-only TLS + PQ handshake** | Relay wire v6+ (`HelloV6` / PQ-authenticated handshake) + strict hybrid-only `rustls` client policy (zero classical `kx_groups` fallback, plus ML-KEM-1024 CNSA 2.0 option) exposed on `privatebase::SyncConfig` / `privatebase::capabilities()` | `crates/arxiph-store/src/security_level.rs` (`probe_private_base_pq_posture` → `relay_strict_pq_handshake`), `crates/arxiph-store/src/vault.rs` (enable strict PQ transport option when opening sync engine) | `crates/arxiph-store/tests/cnsa_security_level.rs` (`probe_private_base_pq_posture_reflects_pinned_sdk_capabilities`), `crates/arxiph-watchtower/tests/quantum_exposure.rs` (`platform_exceptions_are_driven_by_probed_private_base_capabilities`), plus new loopback relay classical-peer refusal test |
| **2** | **Peer-to-peer (`iroh`) strict hybrid-only transport & PQ PeerId** | Strict hybrid-only QUIC TLS 1.3 refusal policy + PQ/hybrid peer identity verification exposed on `peer-transport-iroh` / `privatebase` | `crates/arxiph-store/src/security_level.rs` (`probe_private_base_pq_posture` → `iroh_strict_pq_transport`), `crates/arxiph-store/src/vault.rs` | `crates/arxiph-store/tests/cnsa_security_level.rs` + `crates/arxiph-watchtower/tests/quantum_exposure.rs` (asserts `platform/pb-iroh-transport` clears automatically) |
| **3** | **Share message ratchet per-frame signatures (optional upgrade from Ed25519)** | `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN > 64` (PQ/hybrid per-frame signatures or MLS group messaging) | Already wired automatically in `crates/arxiph-store/src/security_level.rs` (`MESSAGE_FRAME_SIG_LEN > ED25519_SIGNATURE_LEN`) → `crates/arxiph-watchtower/src/offline/quantum.rs` | `crates/arxiph-store/tests/cnsa_security_level.rs` & `crates/arxiph-watchtower/tests/quantum_exposure.rs` (zero Arxiph UI code changes needed; clears `platform/pb-ratchet-frame-ed25519` automatically) |
| **4** | **Native Private Base CNSA 2.0 `alg_id` / `SealedEnvelope` support** | Optional upstream `ML-KEM-1024` / `ML-DSA-87` envelope & sync-key support inside `sealed-envelope` / `device-keys` | `crates/arxiph-crypto/src/{recipient,signature}.rs` (can delegate directly to `sealed-envelope` once available while preserving `alg_id = 0x02` / `0x12` wire compatibility) | `crates/arxiph-crypto/tests/cnsa_profile.rs` & `crates/arxiph-store/tests/cnsa_security_level.rs` |

---

## 5. What Is Left Open

1. **Upstream Private Base PQ Transport & Ratchet (Next Wave Re-Pin):** Items #1–#3 in §4 above are waiting on `BaseDatum/privatebase` relay wire v6, strict hybrid-only `iroh` transport, and MLS / PQ ratchet frame signatures. Arxiph stays pinned to `a823511f` for Wave 15 per owner ruling.
2. **External Security Audit Execution:** `docs/audit-brief.md` and `docs/crypto-inventory.md` are ready for review and publishing; engaging an external auditor is the owner's call.
3. **Minor Pre-Existing UI Polish (Non-Blocking):**
   - On desktop 216 px sidebar, `"Synced · Private Base · E2EE"` truncates slightly (`• Synced · Private Ba...`) next to the Settings and Lock icon buttons (`• Local vault · E2EE` fits fully; full string is in the accessible label).
   - In `workspace-audit-proxy-desktop.png`, long actor labels (`"Agent: Cloud Coding Assistant"`) still ellipsize slightly inside the 196 px `Actor` column.
   - In light mode `BREACH SCREENING`, the Rune kit off-state `Switch` track has modest contrast on warm bone cards; can be tuned in `arxiph-theme` / `rune-kit-core` tokens in a future UI pass.
   - In `sync-invite-qr-desktop.png`, adding ~4–6 px of inner quiet-zone padding around the QR tile would increase the quiet zone from ~3.5 modules to a strict 4-module ISO margin.
