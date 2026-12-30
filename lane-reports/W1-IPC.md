# Lane Report: W1-IPC (BP-22 / T15)

**Task:** Build `basepass-ipc` protocol & authenticated local transport  
**Owned paths:** `crates/basepass-ipc/**`, `crates/basepass-platform/**`  
**Contract seam:** S7 (+ S1 secret types from `basepass-crypto`, plus binding Post-Quantum ruling)

---

## Files Written

### `crates/basepass-ipc` (`#![forbid(unsafe_code)]`, sans-I/O, `wasm32`-clean)
- `crates/basepass-ipc/Cargo.toml`
- `crates/basepass-ipc/PROTOCOL.md` — Complete protocol specification (framing, X-Wing pairing ceremony, forward-secret X-Wing session handshake, directional XChaCha20-Poly1305 counter-nonce encryption, AAD layout, algorithm IDs, and error codes)
- `crates/basepass-ipc/src/lib.rs` — Crate root, `PROTOCOL_VERSION = 1`, `MAX_FRAME_BYTES = 1 MiB`, algorithm ID constants (`KEM_ALG_XWING_V1`, `AEAD_ALG_XCHACHA20_POLY1305_V1`, `KDF_ALG_BLAKE3_V1`), and public re-exports (including S1 secret types)
- `crates/basepass-ipc/src/error.rs` — `IpcError`, `IpcErrorCode`
- `crates/basepass-ipc/src/serde_secret.rs` — Internal serde adapters for `SecretString`, `Option<SecretString>`, `SecretBytes`, and unpadded base64 byte fields
- `crates/basepass-ipc/src/messages.rs` — `IpcRequest`, `IpcResponse` (both `#[serde(tag = "op", rename_all = "snake_case")]`), `RpcRequestEnvelope`, `RpcResponseEnvelope`, `WireFrame` (`"v": 1`), `WirePayload`, `UnlockMethod`, `IpcItemType`, `ItemQueryFilter`, `ItemSummary`, `ItemPayload`, `ItemField`, `UserVerificationRequirement`
- `crates/basepass-ipc/src/codec.rs` — 4-byte big-endian length-prefixed JSON codec (`encode_frame`, `decode_frame`, `decode_payload`, `encode_json_frame`, `decode_json_frame`, `encode_raw_payload`, `parse_length_prefix`, incremental `FrameDecoder`) + proptests
- `crates/basepass-ipc/src/crypto.rs` — `EphemeralRng` (BLAKE3 XOF over `getrandom`), `XWingKeypair`, `XWingPublicKey` (wrapping `x_wing::DecapsulationKeyRejectNonContrib`), `PairingKey`, `PairingCode` (6-digit SAS `NNN-NNN`), `ClientCredentials`, `PairedClientRecord`, `PairedClientStore`, `InMemoryPairedClientStore`, `generate_client_id`, `server_ek_fingerprint`
- `crates/basepass-ipc/src/pairing.rs` — Sans-I/O `ClientPairing`, `ServerPairing`, `PendingPairingPrompt`, `DEFAULT_PAIRING_TTL_SECS`, `MAX_CLIENT_LABEL_BYTES`
- `crates/basepass-ipc/src/session.rs` — Sans-I/O `ClientHandshake`, `ServerHandshake`, `Session`, `SessionRole` with directional XChaCha20-Poly1305 counter nonces, AAD binding, replay/reorder rejection, and explicit `close()` + `ZeroizeOnDrop`

### `crates/basepass-platform` (`#![deny(unsafe_code)]`; zero `unsafe` on Unix, documented `#[allow(unsafe_code)]` only for Win32 token-SID calls)
- `crates/basepass-platform/Cargo.toml`
- `crates/basepass-platform/src/lib.rs` — Preserved existing `PlatformKind`, `PlatformError`, `current_platform()`, `pub use device_keys;`; added `#![deny(unsafe_code)]` and `pub mod ipc;`
- `crates/basepass-platform/src/ipc/mod.rs` — `IpcTransportError`, `IpcEndpoint`, `default_ipc_endpoint()`, `MACOS_APP_GROUP_ID`, `DEFAULT_SOCKET_FILENAME`, `IpcListener`, `IpcConnection`, `AuthenticatedServerChannel`, `AuthenticatedClientChannel`, `pair_client_over_connection`, `ServerPairingTransport`
- `crates/basepass-platform/src/ipc/peer.rs` — `PeerIdentity`, `PeerPolicy`, `verify_peer_credentials()` (Linux `SO_PEERCRED`, macOS `LOCAL_PEERCRED` + `LOCAL_PEERPID` via safe `nix`, Windows `GetNamedPipeClientProcessId`/`GetNamedPipeServerProcessId` + `OpenProcess`/`OpenProcessToken`/`GetTokenInformation(TokenUser)`/`EqualSid` via `windows-sys`)
- `crates/basepass-platform/src/ipc/security.rs` — Unix `0700` dir ownership/symlink validation + `0600` socket permissions; Windows `D:P(A;;GA;;;<USER_SID>)` protected-DACL `SecurityDescriptor` builder
- `crates/basepass-platform/tests/ipc_cross_process.rs` — Real cross-process IPC integration tests for Linux, macOS, and Windows

---

## Public API Exposed

### `basepass_ipc`
- Constants: `PROTOCOL_VERSION: u16 = 1`, `MAX_FRAME_BYTES: usize = 1024 * 1024`, `LENGTH_PREFIX_BYTES: usize = 4`, `KEM_ALG_XWING_V1: u8 = 0x01`, `AEAD_ALG_XCHACHA20_POLY1305_V1: u8 = 0x01`, `KDF_ALG_BLAKE3_V1: u8 = 0x01`, `DEFAULT_PAIRING_TTL_SECS: u64 = 120`, `MAX_CLIENT_LABEL_BYTES: usize = 128`
- Messages: `IpcRequest` (`Ping`, `Status`, `Unlock`, `Lock`, `ItemQuery`, `ItemGet`, `TotpCode`, `PasskeyCreate`, `PasskeyGet`, `ClipboardCopy`, `SshSign`), `IpcResponse` (`Pong`, `Status`, `Unlocked`, `Locked`, `ItemQueryResult`, `ItemDetail`, `TotpCode`, `PasskeyCreated`, `PasskeyAssertion`, `ClipboardCopied`, `SshSigned`, `Error`), `RpcRequestEnvelope`, `RpcResponseEnvelope`, `WireFrame`, `WirePayload`, `IpcError`, `IpcErrorCode`
- Codec: `encode_frame`, `decode_frame`, `decode_payload`, `encode_json_frame`, `decode_json_frame`, `encode_raw_payload`, `parse_length_prefix`, `FrameDecoder`
- Crypto & Pairing: `XWingKeypair`, `XWingPublicKey`, `PairingKey`, `PairingCode`, `ClientCredentials`, `PairedClientRecord`, `PairedClientStore`, `InMemoryPairedClientStore`, `ClientPairing`, `ServerPairing`, `PendingPairingPrompt`, `generate_client_id`, `server_ek_fingerprint`
- Session: `ClientHandshake`, `ServerHandshake`, `Session`, `SessionRole`
- Re-exported S1 secret types: `ExposeSecret`, `ExposeSecretMut`, `SecretBox`, `SecretBytes`, `SecretString`, `secret_bytes`

### `basepass_platform`
- Preserved: `PlatformKind`, `PlatformError`, `current_platform()`, `pub use device_keys;`
- Added under `basepass_platform::ipc`: `IpcTransportError`, `IpcEndpoint`, `default_ipc_endpoint()`, `MACOS_APP_GROUP_ID`, `DEFAULT_SOCKET_FILENAME`, `PeerIdentity`, `PeerPolicy`, `verify_peer_credentials()`, `IpcListener`, `IpcConnection`, `AuthenticatedServerChannel`, `AuthenticatedClientChannel`, `pair_client_over_connection()`, `ServerPairingTransport`

---

## Post-Quantum

- **Hybrid PQ key agreement everywhere in IPC:** Following the binding 2026-12-29 post-quantum ruling, both the pairing ceremony (`PairStart`/`PairChallenge`/`PairConfirm`/`PairComplete`) and every per-connection forward-secret session handshake (`ClientHello`/`ServerHello`/`ClientFinish`) use **X-Wing** (`X25519 + ML-KEM-768`, crate `x-wing = { version = "0.1.1", features = ["zeroize"] }`, rejecting non-contributory X25519 points via `DecapsulationKeyRejectNonContrib`) instead of bare X25519.
- **Algorithm agility:** Every KEM frame carries `alg_id: u8` (`KEM_ALG_XWING_V1 = 0x01`) and every encrypted frame carries `aead_id: u8` (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`); unknown IDs are rejected immediately.
- **Quantum-safe symmetric layer:** Session frames use 256-bit `XChaCha20-Poly1305` with directional keys and strict monotonic counter+salt nonces, and all KDFs, transcripts, and MACs use 256-bit `BLAKE3`.
- **Zeroization:** Ephemeral X-Wing decapsulation keys, KEM shared secrets, derived session keys/salts, and temporary plaintext JSON buffers zeroize on drop and on explicit `Session::close()`.

### Still Classical
- **WebAuthn passkey and OpenSSH RPC payload fields (`IpcRequest::PasskeyCreate`, `PasskeyGet`, `SshSign`):** Carry COSE algorithm IDs (e.g., `-7` ES256, `-8` EdDSA, or future ML-DSA COSE IDs) and OpenSSH algorithm strings/signatures dictated by the external W3C WebAuthn / OpenSSH standards. `basepass-ipc` itself performs no classical-only cryptography; all transport/pairing key agreement is hybrid PQ X-Wing.

---

## New Dependencies (Exact Versions & Features)

### `crates/basepass-ipc/Cargo.toml`
- `basepass-crypto.workspace = true` (S1 secret types)
- `base64 = "0.23.1"` (aligned with Private Base `Cargo.toml` & `Cargo.lock`)
- `blake3.workspace = true` (`1.8.9`)
- `chacha20poly1305.workspace = true` (`0.11.0`, `features = ["zeroize"]`)
- `getrandom = "0.4.4"` (`wasm32` target adds `features = ["wasm_js"]`)
- `subtle = "2.6.1"`
- `uuid.workspace = true` (`1.29.3`, `features = ["v7", "serde"]`)
- `x-wing = { version = "0.1.1", features = ["zeroize"] }` (exact match to Private Base)
- `zeroize.workspace = true` (`1.9.2`, `features = ["derive"]`)
- Dev: `proptest = "1.12.0"`

### `crates/basepass-platform/Cargo.toml`
- `basepass-ipc.workspace = true`
- `dirs = "7.0.0"` (aligned with Private Base)
- `interprocess = { version = "2.4.11", features = ["tokio"] }`
- `tokio.workspace = true` (`1.54.2`)
- `uuid.workspace = true`
- Unix target: `nix = { version = "0.32.0", features = ["socket", "user"] }`
- Windows target:
  - `widestring = "1.2.1"` (unifies cleanly with `interprocess 2.4.11`'s `widestring = "1.0.2"`)
  - `windows-sys = { version = "0.61.2", features = ["Win32_Foundation", "Win32_Security", "Win32_Security_Authorization", "Win32_System_Pipes", "Win32_System_Threading"] }` (matches `interprocess 2.4.11`'s `windows-sys 0.61`)
- Dev: `tempfile = "3.27.0"`

---

## Crate APIs Verified vs. Assumed

### Verified directly from source
- `x-wing 0.1.1` (`~/.cargo/registry/src/.../x-wing-0.1.1/src/lib.rs`) + `kem 0.3.0` + `rand_core 0.10.1` + `crypto-common 0.1.7`: `DecapsulationKeyRejectNonContrib`, `EncapsulationKey`, `Ciphertext`, `ENCAPSULATION_KEY_SIZE`, `DECAPSULATION_KEY_SIZE`, `CIPHERTEXT_SIZE`, `Encapsulate::encapsulate_with_rng`, `TryDecapsulate::try_decapsulate`, `KeyExport::to_bytes`, `Decapsulator::encapsulation_key`, `TryRng`/`TryCryptoRng`/`utils::next_word_via_fill`
- `chacha20poly1305 0.11.0` + `aead 0.6.1`: `XChaCha20Poly1305`, `Key::from([u8; 32])`, `XNonce::from([u8; 24])`, `Aead::{encrypt, decrypt}`, `Payload { msg, aad }`, `ZeroizeOnDrop`
- `secrecy 0.10.3`: `SecretBox::init_with_mut`, `SecretString`, `ExposeSecret`
- `blake3 1.8.9`: `derive_key`, `Hasher::{new_derive_key, new_keyed, finalize, finalize_xof}`
- `getrandom 0.4.4`: `getrandom::fill(&mut [u8])`, `wasm_js` feature
- `base64 0.23.1`: `engine::general_purpose::STANDARD_NO_PAD`, `Engine::encode`/`decode`
- `subtle 2.6.1`: `ConstantTimeEq::ct_eq`
- `interprocess 2.4.11` (inspected directly from `crates.io` `interprocess-2.4.11.crate` source): `local_socket::tokio::{prelude::*, Listener, Stream}`, `ListenerOptions::{new, name, reclaim_name, try_overwrite, max_spin_time, create_tokio}`, `os::unix::local_socket::ListenerOptionsExt::mode` (verified Linux/FreeBSD/OpenBSD only; returns `Unsupported` on macOS!), `os::windows::local_socket::ListenerOptionsExt::security_descriptor`, `os::windows::security_descriptor::SecurityDescriptor::deserialize(&U16CStr)`, `traits::StreamCommon::peer_creds`, `PeerCreds::{euid, egid, pid}`, `uds_local_socket::tokio::Stream::inner(&self) -> &tokio::net::UnixStream`, Windows `named_pipe::tokio::DuplexPipeStream::peer_process_id` (dispatches client/server PID automatically)
- `nix 0.32.0`: `unistd::geteuid`, `sys::socket::{getsockopt, sockopt::LocalPeerPid}`
- `windows-sys 0.61.2`: `OpenProcess`, `OpenProcessToken`, `GetCurrentProcess`, `GetTokenInformation`, `EqualSid`, `ConvertSidToStringSidW`, `CloseHandle`, `LocalFree`, `TOKEN_USER`, `SID_AND_ATTRIBUTES`, `TOKEN_QUERY`, `TokenUser`, `PROCESS_QUERY_LIMITED_INFORMATION`, `ERROR_INSUFFICIENT_BUFFER`
- `widestring 1.2.1`: `U16CString::from_str`, `U16CStr::from_ptr_str`
- `dirs 7.0.0`: `runtime_dir`, `state_dir`, `data_local_dir`, `home_dir`

### Assumed (frozen seam, authored in parallel by W1-CRYPTO)
- `basepass_crypto::secret::{ExposeSecret, ExposeSecretMut, SecretBox, SecretBytes, SecretString, secret_bytes}` per Contract Seam S1 (`docs/contracts/wave-1.md`).

---

## Tests Written

- **`crates/basepass-ipc/src/codec.rs`**:
  - `encode_decode_wire_frame_roundtrip`
  - `rejects_empty_and_oversized_frames`
  - `rejects_unsupported_protocol_version`
  - `rejects_trailing_bytes`
  - `request_and_response_use_op_tag`
  - `incremental_decoder_handles_byte_by_byte_and_multiple_frames`
  - `prop_encrypted_frame_roundtrip_arbitrary_chunking` (proptest)
  - `prop_decoder_never_panics_on_arbitrary_bytes` (proptest)
- **`crates/basepass-ipc/src/pairing.rs`**:
  - `full_xwing_pairing_ceremony_succeeds_when_approved`
  - `pairing_rejected_without_desktop_approval`
  - `pairing_rejected_when_expired`
  - `pairing_rejects_tampered_server_mac_and_client_mac`
- **`crates/basepass-ipc/src/session.rs`**:
  - `authenticated_handshake_and_encrypted_rpc_roundtrip` (including `Debug` secret redaction & ciphertext secrecy check)
  - `rejects_unpaired_client_before_any_vault_command`
  - `rejects_wrong_pairing_key_for_known_client_id`
  - `rejects_revoked_client`
  - `rejects_replay_reordering_reflection_and_ciphertext_tampering`
  - `close_zeroizes_ephemeral_session_keys_and_blocks_further_use`
  - `rejects_server_hello_with_corrupted_mac_or_wrong_client_store`
- **`crates/basepass-platform/src/ipc/mod.rs` & `peer.rs`**:
  - `default_policy_is_same_current_user`
  - `default_endpoint_resolves_for_current_os`
  - `unix_socket_and_dir_have_strict_owner_only_permissions` (`#[cfg(unix)]`, verifies `0700` dir + `0600` socket)
  - `full_pairing_and_authenticated_session_over_local_socket` (`#[cfg(any(unix, windows))]`)
  - `unpaired_client_rejected_before_any_vault_command` (`#[cfg(any(unix, windows))]`)
  - `mismatched_os_uid_rejected_before_handshake` (`#[cfg(unix)]`)
  - `mismatched_windows_sid_rejected_before_handshake` (`#[cfg(windows)]`)
- **`crates/basepass-platform/tests/ipc_cross_process.rs`**:
  - `cross_process_authenticated_ipc_and_unpaired_rejection` + `cross_process_child_worker` (`#[cfg(any(unix, windows))]` — spawns real child OS processes, asserts peer PID matches child PID, completes X-Wing handshake + encrypted `Ping` & `TotpCode` RPCs, and verifies unpaired child process is rejected with `NotPaired` before any vault command executes)

---

## Requests for Integrator / Other Lanes

1. **`crates/basepass-native-host/src/main.rs` (integrator):** Currently has an exhaustive `match request { IpcRequest::Ping => ... }` on `basepass_ipc::IpcRequest` (lines 41–45). Adding the new `IpcRequest` variants requires adding a catch-all arm (e.g., `_ => IpcResponse::Error { code: IpcErrorCode::InvalidRequest, message: "not yet wired to desktop IPC".into() }`) until T30 wires `basepass-native-host` to `AuthenticatedClientChannel`.
2. **Root `Cargo.toml` (integrator):** Consider promoting shared deps (`x-wing`, `getrandom`, `subtle`, `base64`, `dirs`, `proptest`, `tempfile`) into `[workspace.dependencies]` once all wave-1 lanes merge. Also note `interprocess 2.4.11` is license `0BSD OR Apache-2.0` — verify `0BSD` (or `Apache-2.0`) passes `deny.toml` (it is dual-licensed `Apache-2.0`, so `Apache-2.0` satisfies the allowlist).
3. **W1-CRYPTO:** `basepass-ipc` imports `basepass_crypto::secret::{ExposeSecret, ExposeSecretMut, SecretBox, SecretBytes, SecretString, secret_bytes}` per frozen seam S1.

---

## Decisions & Open Questions

- **Decision — X-Wing over bare X25519:** Per the binding Post-Quantum ruling in `docs/contracts/wave-1.md`, all pairing and per-connection session key agreements use X-Wing (`x-wing 0.1.1`, `DecapsulationKeyRejectNonContrib`) with explicit `alg_id: u8 = 0x01`, rather than bare X25519.
- **Decision — macOS `mode(0o600)` handling:** `interprocess 2.4.11`'s `ListenerOptionsExt::mode()` explicitly returns `ErrorKind::Unsupported` on macOS (it only supports Linux, FreeBSD 14.3+, and OpenBSD). On Linux we use both `0o700` parent dir + `.mode(0o600)` + post-bind `0o600`; on macOS we create the parent dir `0o700` (with ownership & symlink verification) before bind and apply `0o600` immediately after bind, eliminating cross-user access windows.
- **Decision — Windows named pipe naming:** Default pipe name is scoped per user SID (`basepass-ipc-<USER_SID>`) in addition to the protected DACL `D:P(A;;GA;;;<USER_SID>)`, preventing cross-user pipe-name squatting on multi-user Windows systems.
- **Open question (Wave 2 / T21):** On macOS/Windows, once code-signed desktop/extension bundles exist, `PeerPolicy` can be extended with optional code-signature / Team ID / Authenticode verification on top of `SameCurrentUser` without breaking the `PeerPolicy` API.
