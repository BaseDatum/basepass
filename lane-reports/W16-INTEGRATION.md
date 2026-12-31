<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Wave 16 Integration Report — Private Base PQ Re-Pin (`054458ec`)

- **Date:** 2026-12-31
- **Branch / Worktree:** `w16` (`/Users/sky/Develop/skymoore/cipharx-w16`), base `origin/main` @ `955fbd3` (Wave 15)
- **Pinned `BaseDatum/privatebase`:** `054458ec40ecf1914bd8cf2ac8158d27297703a9` (`054458ec`, uniform across all 16 workspace dependencies in root `Cargo.toml`, `fuzz/Cargo.toml`, and `[patch.crates-io]` `openmls_sqlite_storage`)
- **Pinned `anomalyco/rune`:** `9f5126a8ce8e92dda7b061b36487900e30b3219a` (unchanged, isolated to `arxiph-app` and `arxiph-theme`)
- **Keychain / Network Isolation Hygiene:** Every test ran with `ARXIPH_KEYSTORE=memory` and `PRIVATEBASE_NOTIFY=off`, zero touches to the user's login/iCloud keychains, and zero calls to live hosted Private Base endpoints (all transport tests run against in-process loopback relays and loopback `iroh` endpoints).

---

## 1. Re-Pin Summary & Upstream Breakage Fixes

1. **Uniform Pin Bump (`a823511f` → `054458ec`):**
   - Updated every `BaseDatum/privatebase.git` rev in root `Cargo.toml` and `fuzz/Cargo.toml` from `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864` to `054458ec40ecf1914bd8cf2ac8158d27297703a9`.
   - Added Private Base's `[patch.crates-io]` stand-in (`openmls_sqlite_storage = { git = "https://github.com/BaseDatum/privatebase.git", rev = "054458ec40ecf1914bd8cf2ac8158d27297703a9" }`) to root `Cargo.toml` and `fuzz/Cargo.toml` (mirroring Private Base's root `Cargo.toml` because `openmls 0.10.0` declares `openmls_sqlite_storage` behind weak features that Cargo still locks, which would otherwise conflict with `rusqlite 0.44` / `sqlite-wasm-rs 0.7.1`).
   - Added `libcrux-ml-kem`, `libcrux-ml-dsa`, and `openmls` opt-level overrides to `[profile.dev.package]` matching Private Base's dev profile.
   - Added `peer-transport`, `peer-transport-iroh`, `relay-server` (`default-features = false`), and `virtual-device-protocol` at the exact same pinned rev in `[workspace.dependencies]` (gated behind `arxiph-store`'s `sync` feature so local-vault `--no-default-features` mobile AutoFill builds stay lean).
2. **Upstream Test Fixture Fix (`arxiph-platform`):**
   - `privatebase-native@054458ec` upgraded `provision_prf_credential` to offer post-quantum COSE algorithms first (`PROVISION_COSE_ALGS = &[-49, -48, -7, -8, -257]`) and strictly validate `response.publicKeyAlgorithm` / CBOR `attestationObject` in `parse_create_response`.
   - Updated the mock `ScriptedPrfAuthenticator::create` in `crates/arxiph-platform/tests/unlock_multi_method.rs` to return `response.publicKeyAlgorithm` matching the requested `pubKeyCredParams` instead of a 1-byte dummy CBOR `attestationObject`.
3. **Live Probe Wiring (`arxiph-store`, `arxiph-app`):**
   - Upgraded `arxiph_store::probe_private_base_pq_posture()` to inspect the pinned SDK live (cached in `OnceLock`, never hard-coded):
     - `relay_server::RELAY_PROTOCOL_VERSION_CURRENT >= relay_server::RELAY_PROTOCOL_VERSION_V6` (`6`)
     - `sync_engine::relay_bridge_tls::RelayTlsPolicy::default().build_client_tls_config()` → `rustls::ClientConfig` PQ-only `kx_groups` & TLS 1.3-only cipher suites
     - `virtual_device_protocol::tls::ClientTlsConfig::with_webpki_roots().build_client_config()` → PQ-only `kx_groups` & TLS 1.3-only cipher suites
     - `sync_engine::http_tls::build_http_tls_config(HttpTlsPolicy::FirstPartyPqOnlyTls13)` → PQ-only `kx_groups` & TLS 1.3-only cipher suites
     - `sealed_envelope::tls::pq_only_provider()` (re-exported by `relay_server::pq_only_provider`, attached unconditionally by `peer_transport_iroh::IrohTransport`) → PQ-only `kx_groups` & TLS 1.3-only cipher suites
     - `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN > ED25519_SIGNATURE_LEN`
   - Added `VaultOpenOptions::require_pq_transport` (`with_require_pq_transport(bool)`) and `validate_sync_transport_policy(...)` called by `ArxiphVault::open` and `ArxiphVault::join_with_invite` (plus `ensure_crypto_provider()` in `start_sync`): enforces TLS-only relay & Virtual Device URLs on non-loopback hosts under `CNSA 2.0`, and refuses plaintext endpoints even on loopback when `require_pq_transport` is `true`.
   - Updated `WatchtowerViewState::default()`, `clear_and_zeroize()`, and Watchtower scene builders in `crates/arxiph-app/src/feature_views_state.rs` to source platform exceptions from `probe_private_base_pq_posture()` rather than `PrivateBasePqCapabilities::default()`. Both `"classical (pending Private Base)"` rows clear automatically in Watchtower and `Settings › Security` with zero UI special cases.

---

## 2. Wave 15 §4 Re-Pin Checklist Status

| # | Checklist Item | Status at `054458ec` | Wiring & Proving Tests / Missing Upstream API |
| :--- | :--- | :--- | :--- |
| **1** | **Relay & Virtual Device strict hybrid-only TLS + PQ handshake** | **DONE** *(note: `X25519MLKEM768` + TLS 1.3 + `HelloV6` hybrid peer proofs + `PBMX` v3 + hybrid VD auth are live & mandatory; optional CNSA 2.0 `ML-KEM-1024` override on Private Base's `pq_only_provider()` is not yet exposed upstream)* | **Wired in:** `crates/arxiph-store/src/security_level.rs` (`probe_private_base_pq_posture` → `relay_strict_pq_handshake == true`, `validate_sync_transport_policy`), `crates/arxiph-store/src/vault.rs` (`VaultOpenOptions::require_pq_transport` & `ArxiphVault::open`), `crates/arxiph-store/src/sync_control.rs` (`join_with_invite`, `start_sync`).<br>**Proving tests:** `crates/arxiph-store/tests/cnsa_security_level.rs` (`probe_private_base_pq_posture_reflects_pinned_sdk_capabilities`, `cnsa2_and_require_pq_transport_refuse_plaintext_sync_endpoints`), `crates/arxiph-store/tests/pq_relay_loopback.rs` (`loopback_relay_enforces_pq_tls_and_hello_v6_and_refuses_classical_peers`), `crates/arxiph-watchtower/tests/quantum_exposure.rs` (`platform_exceptions_are_driven_by_probed_private_base_capabilities`), `crates/arxiph-app/tests/quantum_exposure_ui.rs` (`quantum_exposure_populated_and_empty_states_render_exact_copy`). |
| **2** | **Peer-to-peer (`iroh`) strict hybrid-only transport & PQ PeerId** | **DONE** *(strict hybrid-only QUIC TLS 1.3 `X25519MLKEM768` enforced unconditionally by `IrohTransport`, paired with RFC 10073 hybrid `ML-DSA-65 + Ed25519` inner session authentication `SignedPeerSessionHeader` bound to `PeerId`; raw QUIC-layer `iroh::EndpointId` remains Ed25519 per upstream `iroh 1.7.0`, explicitly documented as out of scope in Private Base `docs/pq-upgrade-contract.md §1.2`)* | **Wired in:** `crates/arxiph-store/src/security_level.rs` (`probe_private_base_pq_posture` → `iroh_strict_pq_transport == true`), `crates/arxiph-store/src/vault.rs`, `crates/arxiph-app/src/feature_views_state.rs`.<br>**Proving tests:** `crates/arxiph-store/tests/cnsa_security_level.rs` (`probe_private_base_pq_posture_reflects_pinned_sdk_capabilities`), `crates/arxiph-store/tests/pq_relay_loopback.rs` (`loopback_iroh_transport_enforces_pq_only_kx_and_refuses_classical_peer`), `crates/arxiph-watchtower/tests/quantum_exposure.rs` (`platform_exceptions_are_driven_by_probed_private_base_capabilities`), `crates/arxiph-app/tests/quantum_exposure_ui.rs` (`quantum_exposure_populated_and_empty_states_render_exact_copy` — asserts `platform/pb-iroh-transport` clears automatically). |
| **3** | **Share message ratchet per-frame signatures (optional upgrade from Ed25519)** | **STILL PENDING (Approved Named Exception)** | **Probed state:** `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN == 64` (classical Ed25519 per-frame ratchet signatures under hybrid `ML-DSA-65 + Ed25519` chain certs), so `ratchet_frame_pq == false` and `platform/pb-ratchet-frame-ed25519` remains honestly surfaced as `"Ed25519 (named exception)"`. *(Note: `054458ec` added PQ MLS group messaging via `PrivateBase::messages().enable_group(...)` using X-Wing + RFC 10073 composite signatures, while direct ratchet message frames remain 64-byte Ed25519.)*<br>**Missing upstream API:** PQ/hybrid per-frame ratchet signatures (`sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN > 64`).<br>**Proving tests:** `probe_private_base_pq_posture_reflects_pinned_sdk_capabilities`, `platform_exceptions_are_driven_by_probed_private_base_capabilities`, `quantum_exposure_populated_and_empty_states_render_exact_copy`. |
| **4** | **Native Private Base CNSA 2.0 `alg_id` / `SealedEnvelope` support** | **STILL PENDING** | **Probed state:** `sealed-envelope` (`hpke_wrap.rs`, `signature.rs`, `types.rs`) and `device-keys` at `054458ec` standardize exclusively on X-Wing (`X25519 + ML-KEM-768`) + RFC 10073 `ML-DSA-65 + Ed25519` (`EnvelopeVersion::V1`), and Private Base `docs/pq-upgrade-contract.md §1.2` explicitly marks ML-KEM-1024 / ML-DSA-87 as out of scope for core `sealed-envelope`. Arxiph keeps its own audited CNSA 2.0 wrappers (`alg_id = 0x02` HPKE `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM`; `alg_id = 0x12` pure FIPS 204 `ML-DSA-87`) in `crates/arxiph-crypto/src/{recipient,signature}.rs`.<br>**Missing upstream API:** Native `ML-KEM-1024` wrapping and `ML-DSA-87` signing variants in `sealed-envelope::{hpke_wrap, signature, types}` and `device-keys`.<br>**Proving tests:** `crates/arxiph-crypto/tests/cnsa_profile.rs`, `crates/arxiph-store/tests/cnsa_security_level.rs`. |

---

## 3. Verification Gate Results

| Check | Command | Result |
| :--- | :--- | :--- |
| Formatting | `cargo fmt --all -- --check` | **PASS** (0 diffs) |
| Local-Vault Feature Build | `CARGO_BUILD_JOBS=6 cargo check -p arxiph-store --no-default-features` | **PASS** |
| Workspace Clippy | `CARGO_BUILD_JOBS=6 cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Full Workspace Tests | `CARGO_BUILD_JOBS=6 ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **PASS** — **111 suites (82 non-empty), 698 passed, 0 failed, 1 ignored** *(pre-existing `arxiph-platform::unlock::adapters::tests::desktop_adapters_throwaway_keychain_smoke`, requires explicit `ARXIPH_KEYSTORE=throwaway:<path>`)* |

---

## 4. What Is Left Open

1. **Hosted Private Base Service Rollout:** The live hosted Private Base relay/VD/control-plane deployment does not yet speak relay wire v6 / hybrid v2 attestations; all Wave 16 tests execute against in-process loopback relays and loopback `iroh` endpoints.
2. **Optional CNSA 2.0 `ML-KEM-1024` Override for Private Base First-Party TLS:** Private Base's `sealed_envelope::tls::pq_only_provider()` hard-pins `X25519MLKEM768` (zero classical fallback, TLS 1.3 only) and does not yet expose an optional `SECP384R1MLKEM1024` / `MLKEM1024` selector on `RelayTlsPolicy` or `virtual_device_protocol::tls::ClientTlsConfig`.
3. **Checklist Row 3 (Approved Named Exception):** Share message ratchet per-frame signatures remain 64-byte Ed25519 (`MESSAGE_FRAME_SIG_LEN == 64`), surfaced transparently in Quantum exposure until upstream ships PQ per-frame signatures.
4. **Checklist Row 4:** Core `sealed-envelope` / `device-keys` do not yet offer native `ML-KEM-1024` / `ML-DSA-87`; Arxiph continues to enforce CNSA 2.0 via `arxiph-crypto` (`0x02`/`0x12`) with zero loss of coverage.
5. **Upstream `iroh` Raw QUIC `EndpointId`:** Upstream `iroh 1.7.0` defines `EndpointId` as an Ed25519 raw public key (while `IrohTransport` enforces `X25519MLKEM768`-only QUIC key exchange and Private Base verifies RFC 10073 `ML-DSA-65 + Ed25519` composite `SignedPeerSessionHeader`s bound to `PeerId` inside every session).
