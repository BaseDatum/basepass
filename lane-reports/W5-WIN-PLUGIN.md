<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 5 Lane Report: `W5-WIN-PLUGIN` (T27)

## 1. Summary & Owned Files Written

Implemented the BasePass Windows 11 24H2+ passkey plugin authenticator crate
(`crates/basepass-win-plugin`) and dev MSIX packaging assets (`platforms/windows/`),
aligned with `windows = "0.62.2"` / `windows-core = "0.62.2"` (zero duplicate major
versions in `Cargo.lock`) and zero `unsafe` code on non-Windows targets.

Owned files written:
- `crates/basepass-win-plugin/Cargo.toml` — updated with verified Section 6.3.1 dependencies (`windows 0.62.2`, `windows-core 0.62.2` gated under `[target.'cfg(windows)'.dependencies]`, `ciborium 0.2.2`, `async-trait 0.1.92`, `basepass-platform` with `features = ["ipc"]`, `tempfile 3.27.0` dev-dep).
- `crates/basepass-win-plugin/src/lib.rs` — `#![deny(unsafe_code)]` crate root, all frozen Section 6.3.2 constants, `WinPluginError`, `PluginLockStatus`, `PluginAuthenticatorState`, `is_supported_target()`, `DesktopPasskeyBridge` trait, cross-platform registration/state wrappers, and `#[cfg(windows)]` module gating.
- `crates/basepass-win-plugin/src/ctap.rs` — pure-Rust CTAP2 CBOR codec (`encode_authenticator_get_info_cbor`, `decode_ctap_make_credential_to_ipc`, `encode_ipc_passkey_created_to_ctap`, `decode_ctap_get_assertion_to_ipc`, `encode_ipc_passkey_assertion_to_ctap`, `extract_origin_from_ctap_*`, `map_ipc_error_code`).
- `crates/basepass-win-plugin/src/handler.rs` — cross-platform `PluginAuthenticatorHandler<B: DesktopPasskeyBridge>`, `RequestSignatureVerifier` / `RequireNonEmptySignatureVerifier`, `AddAuthenticatorConfig`, `CredentialMetadataEntry`, fail-closed `get_lock_status`, and in-flight transaction cancellation (`cancel_operation`).
- `crates/basepass-win-plugin/src/ipc_bridge.rs` — cross-platform `IpcDesktopPasskeyBridge` over `basepass-platform::ipc` (`default_ipc_endpoint`, `AuthenticatedClientChannel`, `PairedCredentialFile`, `pair_client_over_connection`) with single-retry reconnect, zero direct vault SQLite access, and ephemeral session key zeroization on close.
- `crates/basepass-win-plugin/src/webauthn_dll.rs` (`#[cfg(windows)]`) — dynamic `LoadLibraryExW(w!("webauthn.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)` + `GetProcAddress` loader for all 8 Windows 11 24H2+ `WebAuthNPlugin*` exports, `#[repr(C)]` structs matching `webauthnplugin.h` / `pluginauthenticator.h`, RAII cleanup guards, and explicit `// SAFETY:` comments.
- `crates/basepass-win-plugin/src/com_server.rs` (`#[cfg(windows)]`) — `IPluginAuthenticator` COM vtable (`IID_IPLUGIN_AUTHENTICATOR`) + `IClassFactory` registered via `CoRegisterClassObject(CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE)` for `CLSID_BASEPASS_PLUGIN`, `std::panic::catch_unwind` FFI panic boundaries, `CoTaskMemAlloc` response buffers, and RAII `CoRevokeClassObject`/`CoUninitialize`.
- `crates/basepass-win-plugin/src/main.rs` — `#![forbid(unsafe_code)]` out-of-process COM LocalServer binary (`basepass-win-plugin.exe` on Windows, matching `AppxManifest.xml`) supporting `-Embedding`/`--serve`, `--register`, `--unregister`, `--pair`, and `--status`.
- `crates/basepass-win-plugin/tests/win_plugin_protocol.rs` — `#![forbid(unsafe_code)]` cross-platform integration tests covering CTAP2 CBOR, PQ ML-DSA preference, PRF, error mapping, cancellation, real X-Wing local IPC pairing & RPC, and `AppxManifest.xml` parity.
- `platforms/windows/AppxManifest.xml` — dev-only MSIX manifest (`xmllint --noout` passed) with placeholder identity, `Windows.Desktop` MinVersion `10.0.26100.0`, `<com:Extension Category="windows.comServer">` for `6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`, and `runFullTrust`.
- `platforms/windows/scripts/build-dev-msix.ps1` — reproducible local dev-only MSIX build/package/optional self-signed `signtool.exe` script staging read-only icons from `assets/brand/out/windows/`.
- `platforms/windows/README.md` — Windows 11 24H2+ architecture, dev sideloading, pairing, and verification guide.

## 2. Public API Exposed & Frozen Seam Compliance

All Section 6.3.2 frozen symbols match verbatim:
- Constants: `BASEPASS_PLUGIN_CLSID_STR` (`"6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04"`), `IID_IPLUGIN_AUTHENTICATOR_STR` (`"d26bcf6f-b54c-43ff-9f06-d5bf148625f7"`), `BASEPASS_WIN_PLUGIN_AAGUID` (16 bytes matching CLSID), `WIN_PLUGIN_PAIRING_FILENAME` (`"win-plugin-ipc-pairing.json"`), `BASEPASS_PLUGIN_DISPLAY_NAME` (`"BasePass"`).
- Error enum: `WinPluginError` with all 8 frozen variants (`UnsupportedPlatform`, `UnsupportedWindowsBuild`, `Win32 { hresult, detail }`, `InvalidCbor(String)`, `InvalidRequestSignature(String)`, `VaultUnavailable(String)`, `UserCancelled`, `Ipc(String)`).
- Functions:
  - `is_supported_target() -> bool`
  - `encode_authenticator_get_info_cbor() -> Result<Vec<u8>, WinPluginError>`
  - `decode_ctap_make_credential_to_ipc(origin: &str, cbor_bytes: &[u8]) -> Result<basepass_ipc::IpcRequest, WinPluginError>`
  - `encode_ipc_passkey_created_to_ctap(resp: &basepass_ipc::IpcResponse) -> Result<Vec<u8>, WinPluginError>`
  - `decode_ctap_get_assertion_to_ipc(origin: &str, cbor_bytes: &[u8]) -> Result<basepass_ipc::IpcRequest, WinPluginError>`
  - `encode_ipc_passkey_assertion_to_ctap(resp: &basepass_ipc::IpcResponse) -> Result<Vec<u8>, WinPluginError>`
- Trait: `DesktopPasskeyBridge` (`status`, `make_credential`, `get_assertion`) with `#[async_trait::async_trait]`.
- Supporting public types: `PluginLockStatus`, `PluginAuthenticatorState`, `PluginAuthenticatorHandler`, `PluginOperationRequest`, `PluginOperationResponse`, `RequestSignatureVerifier`, `RequireNonEmptySignatureVerifier`, `AddAuthenticatorConfig`, `CredentialMetadataEntry`, `IpcDesktopPasskeyBridge`, and `#[cfg(windows)]` `webauthn_dll::WebAuthnPluginLibrary` / `com_server::{CLSID_BASEPASS_PLUGIN, IID_IPLUGIN_AUTHENTICATOR, ComServerRegistration}`.

**Seam divergences:** None on any frozen signature. One architectural note on the upstream `basepass-ipc` seam is documented in Section 4 and Section 8 (`clientDataHash` vs `challenge_b64`).

## 3. Dependency Asks (for Integrator)

None required in root `Cargo.toml`. All dependencies declared in `crates/basepass-win-plugin/Cargo.toml` resolve directly from existing root `[workspace.dependencies]` or exact versions already present in `Cargo.lock`:
- `async-trait = "0.1.92"` (resolves to `0.1.95` in `Cargo.lock`, matching `basepass-core`/`basepass-store`)
- `ciborium = "0.2.2"` (`Cargo.lock:1694`, `Apache-2.0`)
- `windows = "0.62.2"` (`Cargo.lock:10383`, `MIT OR Apache-2.0`, Windows-only target dep with exact 8 Section 6.3.1 features)
- `windows-core = "0.62.2"` (`Cargo.lock:10404`, `MIT OR Apache-2.0`, Windows-only target dep)
- `tempfile = "3.27.0"` (`Cargo.lock:9099`, dev-dependency)

Zero `rune`, `rmcp`, or server dependencies are pulled into `basepass-win-plugin`.

## 4. Glue / Non-Owned File Requests (for Integrator)

- **Required for Wave 5 Gate:** None (`Cargo.toml` already includes `"crates/*"` in `[workspace].members`, and `build-dev-msix.ps1` outputs strictly under `target/windows-msix/` which is already gitignored).
- **Recommended Post-Wave-5 Follow-Up (Non-Blocking, Non-Owned Files):**
  1. `crates/basepass-ipc/src/messages.rs` & `crates/basepass-app/src/desktop/ipc_server.rs`: Add an optional `#[serde(default, skip_serializing_if = "Option::is_none")] pub client_data_hash_b64: Option<String>` field to `IpcRequest::PasskeyCreate` and `IpcRequest::PasskeyGet`. Currently, `ipc_server.rs` always synthesizes `clientDataJSON` from `challenge_b64` and hashes it with SHA-256; CTAP2 / Windows `IPluginAuthenticator` supplies a pre-hashed 32-byte `clientDataHash` (currently forwarded in `challenge_b64`). Supporting `client_data_hash_b64` directly in `ipc_server.rs` will allow Windows 11 browser ceremonies to verify signatures over the browser's exact `clientDataHash`.
  2. `crates/basepass-platform/src/ipc/credentials.rs`: Optionally add `pub const WIN_PLUGIN_PAIRING_FILENAME: &str = "win-plugin-ipc-pairing.json";` alongside `CLI_PAIRING_FILENAME` / `SSH_AGENT_PAIRING_FILENAME` for cross-crate naming symmetry.

## 5. APIs & Tool Versions Verified vs Assumed

**Verified directly from local source / registry / host tools (no compilation run):**
- `crates/basepass-ipc/src/{lib,messages,error,crypto}.rs`: `IpcRequest::{Status, PasskeyCreate, PasskeyGet}`, `IpcResponse::{Status, PasskeyCreated, PasskeyAssertion, Error}`, `IpcErrorCode`, `UserVerificationRequirement`, `PairingCode` (`Display`), `InMemoryPairedClientStore`, `XWingKeypair`.
- `crates/basepass-platform/src/ipc/{mod,credentials}.rs`: `default_ipc_endpoint`, `IpcEndpoint`, `IpcListener`, `IpcConnection`, `AuthenticatedClientChannel`, `AuthenticatedServerChannel`, `ServerPairingTransport`, `PairedCredentialFile`, `pair_client_over_connection`, `IpcTransportError`.
- `crates/basepass-core/src/passkey/mod.rs`: `PasskeyAlgorithm::{MlDsa65, MlDsa44, MlDsa87, Es256, EdDsa, Rs256}` and `to_cose_alg_id` / `from_cose_alg_id`.
- `crates/basepass-app/src/desktop/ipc_server.rs`: `handle_passkey_create` / `handle_passkey_get` base64url conventions and `PasskeyCreated` `attestation_object_b64` CBOR format (`{ "fmt", "attStmt", "authData" }`).
- `~/.cargo/registry/src/.../ciborium-0.2.2`: `Value`, `value::Integer` (`From<u8/u32/i32/i64>`, `TryFrom<Integer> for u8/i32/u32`), `de::from_reader`, `ser::into_writer`.
- `~/.cargo/registry/src/.../windows-0.62.2`, `windows-core-0.62.2`, `windows-result-0.4.1`, `windows-strings-0.5.1`: exact signatures for `LoadLibraryExW`, `GetProcAddress`, `LOAD_LIBRARY_SEARCH_SYSTEM32`, `FreeLibrary`, `CoInitializeEx`, `CoUninitialize`, `CoRegisterClassObject`, `CoRevokeClassObject`, `CoTaskMemAlloc`, `CoTaskMemFree`, `IClassFactory`, `IClassFactory_Vtbl`, `IUnknown`, `IUnknown_Vtbl`, `GUID::from_values`/`from_u128`/`to_u128`, `HRESULT::from_win32`/`is_ok`/`message`, `BOOL`, `PCWSTR`, `PCSTR`, `w!`, `s!`, and all `Win32_Foundation` error constants.
- `platforms/windows/AppxManifest.xml`: validated via `xmllint --noout` (`XML_OK`).
- Read-only brand assets verified on disk: `assets/brand/out/windows/{Square44x44Logo.png, Square150x150Logo.png, basepass.ico}`.

**Assumed / Not Runnable on Machine `333` (macOS host; requires Windows 11 24H2+ 26100+ SDK runner):**
- Exact C struct field layout/ordering in Microsoft's Windows 11 24H2+ `webauthnplugin.h` and `pluginauthenticator.h` (`WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS`, `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE`, `WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS`, `WEBAUTHN_PLUGIN_OPERATION_REQUEST`, `WEBAUTHN_PLUGIN_OPERATION_RESPONSE`, `WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST`, `WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST`, and `IPluginAuthenticator` vtable slot order). Based on public Microsoft Windows 11 Passkey Plugin documentation; must be cross-checked against the Windows 11 SDK 26100+ headers on a Windows CI runner.
- Runtime execution of `WebAuthNPlugin*` exports, COM LocalServer activation (`CoRegisterClassObject` + MSIX `windows.comServer`), `MakeAppx.exe`, and `signtool.exe`.

## 6. Tests Written

All tests live in `crates/basepass-win-plugin/tests/win_plugin_protocol.rs` (`#![forbid(unsafe_code)]`, zero `#[ignore]`, runnable directly on Machine `333` via `cargo test -p basepass-win-plugin`):
1. `frozen_constants_and_guids_are_well_formed` — verifies CLSID/IID/AAGUID/filename/display-name parity and `AddAuthenticatorConfig::default()`.
2. `non_windows_platform_wrappers_report_unsupported_platform` (`#[cfg(not(windows))]`) — verifies `is_supported_target() == false` and clean `WinPluginError::UnsupportedPlatform` returns.
3. `authenticator_get_info_cbor_advertises_pq_algorithms_and_capabilities` — decodes `encode_authenticator_get_info_cbor()` and asserts `FIDO_2_0`/`FIDO_2_1`, `hmac-secret`/`prf`, exact 16-byte `BASEPASS_WIN_PLUGIN_AAGUID`, `rk=true`, `uv=true`, `alwaysUv=true`, `makeCredUvNotRqd=false`, `maxMsgSize >= 16384`, and PQ-first COSE order `[-49, -48, -7, -8, -257]`.
4. `make_credential_ctap_to_ipc_prefers_pq_algorithms_and_roundtrips_response` — asserts PQ algorithm prioritization (`-49`, `-48` moved ahead of `-7`, `-8`), `excludeList`, `options.rk`/`uv`, PRF input salt forwarding, and `PasskeyCreated` -> CTAP2 response encoding including unsigned PRF outputs.
5. `get_assertion_ctap_to_ipc_and_response_roundtrip` — asserts `allowList`, dual PRF salts (`first`/`second`), and `PasskeyAssertion` -> CTAP2 response encoding (`0x01` credential, `0x02` authData, `0x03` signature, `0x04` user, `0x08` PRF outputs).
6. `ctap_decoder_rejects_malformed_oversized_duplicate_and_invalid_payloads` — asserts rejection of empty input, `> MAX_CTAP_CBOR_BYTES`, trailing bytes, non-HTTPS origin, wrong `clientDataHash` length, duplicate CBOR integer keys, `options.up = false`, and `IpcErrorCode` -> `WinPluginError` mapping (`VaultLocked`, `UserDenied`).
7. `handler_enforces_fail_closed_lock_status_signature_check_and_cancellation` — verifies `PluginAuthenticatorHandler` fails closed to `PluginLockStatus::Locked` on bridge error, rejects missing request signatures (`InvalidRequestSignature`), and interrupts an in-flight `make_credential` via `cancel_operation(tx_id)` returning `UserCancelled` with zero leaked transaction entries.
8. `ipc_bridge_end_to_end_xwing_pairing_and_passkey_ceremonies` (`#[cfg(any(unix, windows))]`) — spins up a real `basepass_platform::ipc::IpcListener`, verifies unpaired fail-closed rejection, executes a full X-Wing pairing ceremony with SAS code parity, persists `win-plugin-ipc-pairing.json` via `PairedCredentialFile`, runs `Status`, `PasskeyCreate` (ML-DSA-65), and `PasskeyGet` over an encrypted `AuthenticatedServerChannel` / `AuthenticatedClientChannel`, and verifies `unpair()`.
9. `windows_appx_manifest_matches_clsid_and_contract_requirements` — reads `platforms/windows/AppxManifest.xml` and verifies exact CLSID match (`6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`), dev placeholder identity, `10.0.26100.0`, `windows.comServer`, `basepass-win-plugin.exe`, `runFullTrust`, and zero `orchidb` references.

**Not run on Machine `333` (Windows 11 24H2+ host required):** live `webauthn.dll` registration, COM activation via Windows CredUI, and `MakeAppx.exe` sideloading.

## 7. Post-Quantum

### Post-Quantum / Hybrid Primitives Used
- **Local IPC Pairing & Session Key Agreement (`ipc_bridge.rs`):** **X-Wing (`X25519 + ML-KEM-768`)** via `basepass-ipc` (`KEM_ALG_XWING_V1 = 0x01`) and `basepass-platform::ipc::{pair_client_over_connection, AuthenticatedClientChannel}`.
- **Local IPC Session AEAD & KDF:** **XChaCha20-Poly1305** (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`, 256-bit keys, Grover-safe) and **BLAKE3** (`KDF_ALG_BLAKE3_V1 = 0x01`).
- **Website & OS Passkey Algorithm Negotiation (`ctap.rs`):** `encode_authenticator_get_info_cbor()` and `decode_ctap_make_credential_to_ipc()` advertise and prioritize NIST FIPS 204 **ML-DSA-65** (`COSE -49`) and **ML-DSA-44** (`COSE -48`) ahead of classical algorithms whenever offered by a Relying Party.
- **Secret Hygiene:** Decoded PRF outputs are wrapped in `zeroize::Zeroizing<Vec<u8>>` before CBOR serialization; ephemeral X-Wing IPC session keys are zeroized on channel close/drop.

### Still Classical (Approved External Standard / OS-Hardware Exceptions)
| Primitive / Protocol | Where Used | Reason Classical (External Standard / OS Boundary) |
|---|---|---|
| `ES256 (-7)`, `EdDSA (-8)`, `RS256 (-257)` passkeys | `ctap.rs` (`authenticatorGetInfo` fallback list & CTAP2 request forwarding) | W3C WebAuthn / FIDO2 Relying Parties and Windows 11 `webauthn.dll` that do not yet offer ML-DSA require classical COSE fallback algorithms. |
| `SHA-256` (`clientDataHash`) | `ctap.rs` (32-byte CTAP2 `clientDataHash` validation) | Mandatory 32-byte digest mandated by W3C WebAuthn Level 3 & FIDO CTAP 2.1 (256-bit, Grover-safe 128-bit collision/preimage resistance). |
| Windows Hello / Windows `webauthn.dll` ECDSA P-256 `pbOpSigningPubKey` & `pbRequestSignature` | `webauthn_dll.rs` / `handler.rs` (`RequestSignatureVerifier` seam) | Microsoft Windows 11 24H2+ OS WebAuthn broker protocol signs plugin operation requests using a Windows-provisioned classical ECDSA key; controlled by Windows OS, not BasePass. |
| `SHA-256` Authenticode (`signtool.exe /fd SHA256`) | `platforms/windows/scripts/build-dev-msix.ps1` (dev-only local sideloading) | Required by Windows MSIX `AppxPackaging` / `Add-AppxPackage` verification format. |

## 8. Open Questions / Risks

1. **Windows 11 26100+ SDK Header Layout Verification:** Because Machine `333` is macOS (`aarch64-apple-darwin`), the `#[repr(C)]` FFI structs in `crates/basepass-win-plugin/src/webauthn_dll.rs` and vtable method ordering in `com_server.rs` should be diffed against the exact `webauthnplugin.h` and `pluginauthenticator.h` headers in Windows 11 SDK `10.0.26100.0+` on the first Windows CI run (in particular, check whether Windows SDK expects a `dwVersion` header field on any updated 25H2 struct revision).
2. **`clientDataHash` Passthrough in `basepass-ipc`:** As noted in Section 4, `IpcRequest::{PasskeyCreate, PasskeyGet}` currently accepts `challenge_b64` and `basepass-app/src/desktop/ipc_server.rs` hashes a freshly constructed `clientDataJSON`. Adding an optional `client_data_hash_b64` field in a follow-up PR is needed before end-to-end Windows browser ceremonies will pass relying-party signature verification over the browser's exact `clientDataJSON`.
3. **Full Cryptographic `pbRequestSignature` Verification:** `handler.rs` provides the `RequestSignatureVerifier` trait and structural `RequireNonEmptySignatureVerifier`; plugging in Windows CNG (`BCryptVerifySignature` against `pbOpSigningPubKey` persisted after `WebAuthNPluginAddAuthenticator`) once Microsoft's exact signed-payload byte layout in `pluginauthenticator.h` is confirmed on a Windows 11 24H2+ host will complete cryptographic broker authentication.
4. **Windows `com_server.rs` `#[cfg(windows)]` Cross-Check:** `com_server.rs` and `webauthn_dll.rs` use hand-written `#[repr(C)]` vtables (avoiding `windows-interface`/`windows-implement` proc-macro `unsafe_op_in_unsafe_fn` conflicts) and verified `windows 0.62.2` signatures, but have not been compiled against `x86_64-pc-windows-msvc` on this no-compile lane.
