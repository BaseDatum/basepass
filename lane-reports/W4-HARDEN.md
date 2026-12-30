# Wave 4 Lane Report — `W4-HARDEN`

- **Lane:** `W4-HARDEN` (Hardening: `S1`, `S3`, `S6`)
- **Base Commit:** `0b68601`
- **Contract:** `docs/contracts/wave-4.md` (Sections 5, 6.1, 6.3.1, 8, 9, 10, 12)
- **Mode:** NO-COMPILE writer lane (no `cargo`/`rustc`/`npm`/`bun` builds or mutating `git` commands executed)

---

## 1. Summary & Owned Files Written

Implemented all three assigned Wave 4 hardening tracks strictly within `W4-HARDEN`'s Section 5 ownership boundaries:

- **`S3` — Unified `PairedCredentialFile` (`basepass-platform::ipc`):** Consolidated duplicated X-Wing client credential JSON persistence, symlink/permission validation, atomic sibling temp-file writes, and Windows `icacls.exe` ACL tightening into a single zero-`unsafe` module, and migrated `basepass-native-host` and `basepass-mcp` onto it while preserving 100% of their existing public APIs and error types.
- **`S1` — Persistent Desktop IPC Server Store (`basepass-platform::ipc` + `basepass-app`):** Added `PersistentIpcServerStore` storing the desktop IPC server's X-Wing identity seed (`XWingKeypair`) and `PairedClientRecord` set in an AEAD-encrypted file (`desktop-ipc-store.enc`, `version || nonce || XChaCha20-Poly1305`) sealed under an OS keystore device-bound secret (`encrypted_sqlite::Keystore::get_or_create_device_bound_secret`, with clean `0o600` `desktop-ipc-wrap.key` fallback on headless Linux without Secret Service). Added `IpcServerHandle::start_persistent` so paired CLI/browser/MCP/SSH clients survive desktop restarts and remain authenticated while `BasePassVault` is locked.
- **`S6` — Policy-Gated Desktop IPC Handlers (`basepass-app`):** Replaced the Wave 3 `PermissionDenied` stub in `dispatch_rpc_request` with complete fail-closed, owner-approved implementations for `ClipboardCopy`, `PasskeyCreate`, `PasskeyGet`, and `SshSign` (calling `W4-SSH`'s frozen `basepass_ssh` seam verbatim).

### Owned Files Created / Modified

| Status | Path | Purpose |
|---|---|---|
| Created | `crates/basepass-platform/src/ipc/credentials.rs` | `S3` `PairedCredentialFile`, canonical filename constants, `default_client_credentials_path`, `format_windows_acl_principal`, and `pub(crate)` atomic owner-only file helpers |
| Created | `crates/basepass-platform/src/ipc/server_store.rs` | `S1` `PersistentIpcServerStore`, `PairedClientSummary`, XChaCha20-Poly1305 + OS keystore sealing, headless Linux wrap-key fallback, `PairedClientStore` impl |
| Modified | `crates/basepass-platform/src/ipc/mod.rs` | Declared `pub mod credentials` & `pub mod server_store`, re-exported all §6.1.1 / §6.1.2 public items, added `IpcTransportError::Credentials(String)` |
| Created | `crates/basepass-platform/tests/ipc_credentials.rs` | Integration tests covering `PairedCredentialFile` (`S3`) and `PersistentIpcServerStore` (`S1`) |
| Modified | `crates/basepass-native-host/src/bridge.rs` | Delegated credential load/save/delete/path/ACL-principal to `basepass_platform::ipc::PairedCredentialFile`; added `IpcTransportError::Credentials(_)` match arm in `transport_error_code` |
| Modified | `crates/basepass-mcp/src/approval.rs` | Delegated `load_ipc_credentials` to `PairedCredentialFile::new(path).load()` while preserving exact `Result<ClientCredentials, McpError>` semantics; added credential tests |
| Modified | `crates/basepass-app/src/desktop/ipc_server.rs` | Added `IpcServerHandle::start_persistent` (`S1`), implemented `ClipboardCopy`, `PasskeyCreate`, `PasskeyGet`, `SshSign` (`S6`), refined `approval_dialog_view` callout wording |
| Created | `crates/basepass-app/tests/ipc_hardening.rs` | End-to-end async tests for `S1` restart persistence & revocation and all four `S6` IPC handlers |
| Created | `lane-reports/W4-HARDEN.md` | This lane report |

No unowned files (including `Cargo.toml`, `desktop_state.rs`, `desktop/mod.rs`, `worker.rs`, or `basepass-cli`) were modified.

---

## 2. Public API Exposed & Frozen Seam Compliance

### Seam W4-S1 (§6.1.1) — `basepass_platform::ipc::{credentials, *}`

All frozen items implemented and re-exported from `basepass_platform::ipc` verbatim:
- `PAIRING_CREDENTIALS_DIR_NAME: &str = "basepass"`
- `CLI_PAIRING_FILENAME: &str = "cli-ipc-pairing.json"`
- `NATIVE_HOST_PAIRING_FILENAME: &str = "native-host-pairing.json"`
- `MCP_PAIRING_FILENAME: &str = "mcp-ipc-pairing.json"`
- `SSH_AGENT_PAIRING_FILENAME: &str = "ssh-agent-ipc-pairing.json"`
- `default_client_credentials_path(filename: &str) -> Result<PathBuf, IpcTransportError>`
- `PairedCredentialFile::{new, default_for, path, load, save, delete}`
- `format_windows_acl_principal(domain: Option<&str>, username: Option<&str>) -> Option<String>`
- `IpcTransportError::Credentials(String)` (`#[error("invalid IPC credentials store: {0}")]`)

### Seam W4-S1 (§6.1.2) — `basepass_platform::ipc::{server_store, *}`

All frozen items implemented and re-exported from `basepass_platform::ipc` verbatim:
- `DEFAULT_IPC_SERVER_STORE_FILENAME: &str = "desktop-ipc-store.enc"`
- `DESKTOP_IPC_STORE_KEYSTORE_SERVICE: &str = "io.basepass.ipc"`
- `DESKTOP_IPC_STORE_KEYSTORE_SLOT: &str = "desktop-ipc-server-wrap-key-v1"`
- `DESKTOP_IPC_STORE_AAD: &[u8] = b"BasePass 2026 desktop-ipc-store v1"`
- `PairedClientSummary { client_id: Uuid, label: String, paired_at_unix_secs: u64 }`
- `PersistentIpcServerStore::{load_or_create_default, load_or_create_with_keystore, path, server_identity, insert_and_persist, revoke_and_persist, list_clients, snapshot}`
- `impl PairedClientStore for PersistentIpcServerStore`

### Seam W4-S1 (§6.1.3) — `basepass_app::desktop::ipc_server`

- Preserved `IpcServerHandle::{start, start_with_store, endpoint, paired_clients, stop}` unchanged for Wave 3 callers and `tests/desktop_headless.rs`.
- Added `IpcServerHandle::start_persistent(endpoint: Option<IpcEndpoint>, vault: Arc<RwLock<Option<Arc<BasePassVault>>>>, inbox: WorkerInbox, approvals: Arc<IpcApprovalBridge>, store: Arc<RwLock<PersistentIpcServerStore>>) -> Result<Self, IpcTransportError>`.
- Implemented `ClipboardCopy`, `PasskeyCreate`, `PasskeyGet`, and `SshSign` in `dispatch_rpc_request`.

### Seam Divergences / Precision Notes

- **Zero signature divergences** from Section 6.1.1, 6.1.2, 6.1.3, or 6.3.1.
- **Note on `ClipboardCopy` integer width:** `basepass-ipc` defines `IpcRequest::ClipboardCopy.clear_after_secs: Option<u32>` and `IpcResponse::ClipboardCopied.clear_after_secs: Option<u32>`, while §6.1.3 integrator glue defines `DesktopEvent::IpcClipboardCopy.clear_after_secs: u64`. `handle_clipboard_copy` clamps `secs: u32` to `1..=300` (default `30`), passes `u64::from(secs)` to `DesktopEvent::IpcClipboardCopy`, and returns `IpcResponse::ClipboardCopied { clear_after_secs: Some(secs) }`.
- **Note on `SshSign` signature encoding & fingerprint fallback:** `handle_ssh_sign` encodes `signed.wire_signature` (full RFC 4253 OpenSSH signature blob) with `base64::engine::general_purpose::STANDARD_NO_PAD` (matching `basepass-ipc`'s `serde_secret.rs` convention), and when an imported `SshKeyItem.fingerprint` is blank falls back to `basepass_ssh::compute_ssh_fingerprint(&ssh.public_key)` before rejecting mismatches.
- **Note on `basepass-platform/Cargo.toml` missing dependency in contract §6.1.3 glue:** §6.1.3's glue list for `basepass-platform/Cargo.toml` omitted `chacha20poly1305` (which `server_store.rs` needs directly because `basepass-crypto` does not re-export `Key`/`XNonce`/`Aead`/`Payload` or expose public XChaCha20-Poly1305 sealing helpers). Added to **Dependency Asks** below.

---

## 3. Dependency Asks (for Integrator)

### 3.1 Root `Cargo.toml` (`[workspace.dependencies]`)
```toml
basepass-ssh = { path = "crates/basepass-ssh" }
```
*(Per §11 step 1; `chacha20poly1305 = { version = "0.11.0", features = ["zeroize"] }`, `base64 = "0.23.1"`, `encrypted-sqlite` at `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`, `serde`, `serde_json` are already pinned in root `[workspace.dependencies]`.)*

### 3.2 `crates/basepass-platform/Cargo.toml`
Add optional dependencies under `[dependencies]` (gated strictly behind the `ipc` feature so `basepass-ffi` mobile builds with `--no-default-features` stay desktop-free):
```toml
base64 = { workspace = true, optional = true }
chacha20poly1305 = { workspace = true, optional = true }
encrypted-sqlite = { workspace = true, optional = true }
serde = { workspace = true, optional = true }
serde_json = { workspace = true, optional = true }
```
Update `[features]` `ipc` entry:
```toml
ipc = [
    "dep:basepass-ipc",
    "dep:interprocess",
    "dep:nix",
    "dep:base64",
    "dep:chacha20poly1305",
    "dep:encrypted-sqlite",
    "dep:serde",
    "dep:serde_json",
]
```
Widen the `dirs` target table so Windows also compiles `default_client_credentials_path`:
```toml
[target.'cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))'.dependencies]
dirs = "7.0.0"
```
*(Plus Ruling #4 macOS/Windows default `fido2` target wiring per §6.1.3 / §11.)*

### 3.3 `crates/basepass-app/Cargo.toml`
Add under `[dependencies]` (matching §6.1.3 and §8 exact verified versions):
```toml
base64.workspace = true
basepass-ssh.workspace = true
passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }
passkey-types = "0.6.1"
serde_json.workspace = true
url = "2.5.9"
```

---

## 4. Glue / Cross-File Requests (for Integrator)

### 4.1 `crates/basepass-app/src/desktop_state.rs`
Add `IpcClipboardCopy` variant to `DesktopEvent` (and ensure `fmt::Debug` for `DesktopEvent` redacts `value` — `SecretString` already redacts its `Debug` output as `SecretBox<str>([REDACTED])`, or explicitly render `"<REDACTED>"` if custom `Debug` is used):
```rust
IpcClipboardCopy {
    label: String,
    value: basepass_crypto::secret::SecretString,
    concealed: bool,
    clear_after_secs: u64,
},
```

### 4.2 `crates/basepass-app/src/desktop/mod.rs`
Handle `DesktopEvent::IpcClipboardCopy` inside `apply_desktop_event`:
```rust
DesktopEvent::IpcClipboardCopy {
    label,
    value,
    concealed: _,
    clear_after_secs,
} => {
    use basepass_crypto::secret::ExposeSecret;
    security::copy_secret_with_countdown(
        state,
        &label,
        value.expose_secret(),
        clear_after_secs,
        tx,
    );
}
```
*(Note: `security::copy_secret_with_countdown` uses Rune's `Tx::copy_secret`, which sets concealed/sensitive clipboard metadata on supported OSes and schedules automatic clipboard clearing after `clear_after_secs`.)*

### 4.3 `crates/basepass-app/src/worker.rs`
In `DesktopCommand::StartIpcServer`, prefer `IpcServerHandle::start_persistent` backed by `PersistentIpcServerStore::load_or_create_default()`, falling back cleanly to `IpcServerHandle::start` only if OS config directory / keystore initialization fails (e.g., restricted sandboxed test env):
```rust
let server_res = match basepass_platform::ipc::PersistentIpcServerStore::load_or_create_default() {
    Ok(store) => IpcServerHandle::start_persistent(
        endpoint,
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
        Arc::new(RwLock::new(store)),
    ),
    Err(_) => IpcServerHandle::start(
        endpoint,
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    ),
};
```

---

## 5. Crate APIs Verified vs Assumed

Every external and workspace API used in this lane was verified directly from source on disk:

| Crate / Source | Verified From | Verified APIs |
|---|---|---|
| `encrypted-sqlite` (`privatebase@7cb9c50d`) | `/Users/sky/Develop/BaseDatum/privatebase/crates/encrypted-sqlite/src/{lib,types,keystore,error}.rs` | `Keystore::get_or_create_device_bound_secret(&self, slot: &str) -> Result<LocalDbKey, EncryptedSqliteError>`, `OsKeystore::new`, `InMemoryKeystore::new`, `LocalDbKey::as_bytes`, `EncryptedSqliteError::{NonMigratingKeystoreUnavailable, Keystore}` |
| `privatebase` (`7cb9c50d`) | `/Users/sky/Develop/BaseDatum/privatebase/crates/privatebase/src/lib.rs` | Root re-exports `privatebase::{InMemoryKeystore, Keystore}` |
| `chacha20poly1305 0.11.0` | `~/.cargo/registry/src/.../chacha20poly1305-0.11.0/src/lib.rs` + `encrypted-sqlite/src/keystore.rs` | `Key::from([u8; 32])`, `XNonce::from([u8; 24])`, `XChaCha20Poly1305::new(&key)`, `Aead::{encrypt, decrypt}` with `Payload { msg, aad }` |
| `passkey-types 0.6.1` | `~/.cargo/registry/src/.../passkey-types-0.6.1/src/ctap2/{make_credential,get_assertion,extensions/prf}.rs` | `make_credential::{Request, Options, ExtensionInputs, Response::as_webauthn_bytes}`, `get_assertion::{Request, Options, ExtensionInputs, Response}`, `auth_data.to_vec()`, `AuthenticatorPrfMakeOutputs`, `AuthenticatorPrfGetOutputs`, `webauthn::{PublicKeyCredentialUserEntity, PublicKeyCredentialDescriptor, PublicKeyCredentialParameters}` |
| `passkey-crypto 0.1.2` | `~/.cargo/registry/src/.../passkey-crypto-0.1.2/src/{lib,rust_crypto/mod}.rs` | `RustCryptoSha2::sha256`, `RustCryptoPublicKey::der_from_cose_key` (verified to support ES256/384/512, EdDSA/Ed25519, AND ML-DSA-44/65/87), `iana::Algorithm::{from_i64, to_i64, ML_DSA_65, ML_DSA_44, ML_DSA_87}`, `coset::RegisteredLabelWithPrivate` |
| `basepass-core`, `basepass-store`, `basepass-ipc` | Workspace `crates/*/src/**` | `PasskeyAuthenticator::{new, make_credential, get_assertion}`, `PasskeyAuthenticatorConfig::default` (PQ `ML_DSA_65 (-49)` / `ML_DSA_44 (-48)` preferred), `VaultPasskeyStorage::{new, set_now_ms, set_origin}`, `VaultStore::list_passkeys_for_rp`, `XWingKeypair::{generate, from_seed, export_seed, public_key}`, `KEM_ALG_XWING_V1`, `IpcRequest`/`IpcResponse` variants |
| `basepass-ssh` (`W4-SSH` sibling lane) | `docs/contracts/wave-4.md` §6.3.1 **and** cross-checked against actual `crates/basepass-ssh/src/{lib,keys,error}.rs` | `SSHSIG_MAGIC_PREAMBLE`, `GIT_SSHSIG_NAMESPACE`, `SshSignPurpose`, `SshSignedBlob`, `SshAgentError`, `classify_ssh_sign_payload`, `compute_ssh_fingerprint`, `sign_ssh_payload` |
| `rune` (`9f5126a`) | `.agents/skills/rune/SKILL.md` + `crates/basepass-app/src/desktop/ipc_server.rs` | `Dialog` (`.content_key`, `.open(true)`, `.width(480.0)`, `.fit()`, `.body_padded(true)`, `.body_scrollable(true)`, `.on_close_tx`), `Callout`, `Button`, `Badge` |

**Assumed (none unverified):** Only the Integrator-owned `DesktopEvent::IpcClipboardCopy` enum variant in `desktop_state.rs` is pending Integrator wiring per §6.1.3 glue (exact fields match §6.1.3 verbatim).

---

## 6. Tests Written

### 6.1 `crates/basepass-platform/src/ipc/credentials.rs` (unit tests)
- `stored_pairing_file_debug_redacts_secret_key` — asserts `Debug` output emits `<REDACTED>` and zero secret key characters.
- `validate_config_filename_rejects_traversal` — rejects empty, `.`, `..`, `../`, `/`, `\`.

### 6.2 `crates/basepass-platform/tests/ipc_credentials.rs` (integration tests)
- `canonical_constants_match_contract` — verifies every frozen §6.1.1 / §6.1.2 constant literal.
- `default_client_credentials_path_rejects_traversal` — verifies path traversal rejection.
- `paired_credential_file_round_trip_and_delete` — verifies atomic save, Unix `0o700`/`0o600` enforcement, canonical v1 JSON layout, overwrite, and idempotent delete.
- `paired_credential_file_rejects_invalid_schema_fields` — rejects version != 1, non-X-Wing `kem_alg_id`, wrong key/fingerprint byte lengths, and blank labels.
- `paired_credential_file_rejects_world_or_group_readable_and_symlinks` (`#[cfg(unix)]`) — rejects `0o640`, `0o644`, and symlink load/save/delete.
- `format_windows_acl_principal_handles_domain_and_local_users` — verifies Windows `icacls.exe` principal formatting across domain, local, whitespace, and missing-user cases.
- `persistent_server_store_preserves_xwing_identity_and_clients_across_reload` — verifies `InMemoryKeystore`-backed creation, `XWingKeypair` public key/fingerprint stability across reload, ciphertext header (`version = 1 BE`), zero plaintext label leakage, Unix `0o600`, `Debug` redaction, `list_clients`, `snapshot`, and `revoke_and_persist`.
- `persistent_server_store_fails_closed_on_wrong_key_or_tampering` — verifies wrong keystore key, flipped ciphertext/tag byte, flipped nonce byte, wrong version, truncation, and Unix `0o644` all fail closed with `IpcTransportError::Credentials`.

### 6.3 `crates/basepass-native-host/src/bridge.rs` & `crates/basepass-mcp/src/approval.rs` (unit tests)
- Retained all existing `bridge.rs` tests (round-trip, `0o644` rejection, `Debug` redaction, unpaired rejection, `HostInfo`, malformed JSON, `format_windows_acl_principal`).
- Added `load_ipc_credentials_uses_shared_paired_credential_file` in `approval.rs` testing `NotFound` mapping, `PairedCredentialFile` round-trip, and Unix `0o644` rejection -> `McpError::InvalidConfiguration`.

### 6.4 `crates/basepass-app/tests/ipc_hardening.rs` (end-to-end async IPC tests)
- `s1_persistent_ipc_server_survives_restart_while_vault_is_locked` — pairs client against `IpcServerHandle::start_persistent` while vault is locked, saves credentials with `PairedCredentialFile`, stops server, reloads `PersistentIpcServerStore` from disk, restarts server while vault is still locked, authenticates without re-pairing (`Ping` + `Status { locked: true }`), then revokes client and asserts `NotPaired`.
- `s6_clipboard_copy_enforces_approval_and_clamps_clear_timeout` — verifies denial -> `UserDenied` + zero `IpcClipboardCopy` events, and approval clamps `None -> 30`, `Some(0) -> 1`, `Some(9999) -> 300` while emitting `DesktopEvent::IpcClipboardCopy`.
- `s6_passkey_create_and_get_enforce_rp_id_approval_pq_preference_and_sign_count` — verifies `VaultLocked` when locked; `InvalidRequest` for mismatched domain / PSL (`co.uk`) / `http://` before prompting; `NotFound` on empty RP before prompting; `UserDenied` stores zero passkeys; approved `PasskeyCreate` with `[-7, -49]` selects PQ `ML-DSA-65 (-49)` with valid `clientDataJSON`, SPKI DER, attestation object, and PRF output; two consecutive `PasskeyGet` calls preserve deterministic PRF, emit distinct second PRF output, and advance persisted `sign_count` monotonically (`1 -> 2`).
- `s6_ssh_sign_enforces_fingerprint_approval_and_signs_git_payload` — constructs a valid RFC 8032 Ed25519 OpenSSH keypair and Git `SSHSIG` payload; verifies fingerprint mismatch -> `InvalidRequest` before prompting, missing item -> `NotFound` before prompting, denial -> `UserDenied` (asserting prompt shows key title, fingerprint, and `"Git commit/tag signing"`), and approval returns valid `SshSigned { algorithm: "ssh-ed25519", signature_b64 }` with zero private key bytes leaked.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Used
- **Local IPC Pairing & Session Key Exchange:** **X-Wing** (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`, rejecting non-contributory X25519 points via `basepass-ipc::XWingKeypair`), persisted via its 32-byte seed in `PersistentIpcServerStore` (`S1`) and pinned by `server_ek_fingerprint` in `PairedCredentialFile` (`S3`). Classical KEM downgrades (`kem_alg_id != 0x01`) are rejected fail-closed on load.
- **At-Rest Store & Session Encryption:** **XChaCha20-Poly1305** (256-bit key, 192-bit random nonce, domain-separated AAD `BasePass 2026 desktop-ipc-store v1`) for `desktop-ipc-store.enc` (`S1`) and authenticated IPC session framing.
- **WebAuthn Passkeys (`S6`):** `handle_passkey_create` actively sorts relying-party `pub_key_cred_params` to prefer **ML-DSA-65 (`-49`)**, **ML-DSA-44 (`-48`)**, and **ML-DSA-87 (`-50`)** ahead of classical algorithms whenever the relying party offers them, matching `basepass-core`'s default `pq-passkeys` configuration, and exports ML-DSA SubjectPublicKeyInfo DER via `passkey-crypto 0.1.2`.

### Still Classical (and Why)

| Primitive | Where Used | External Standard / Hardware Reason |
|---|---|---|
| **ECDSA P-256 (`ES256`, `-7`) / Ed25519 (`EdDSA`, `-8`, `-19`)** | `IpcRequest::PasskeyCreate` / `PasskeyGet` (`ipc_server.rs`) | Selected **only** when a WebAuthn relying party does not advertise ML-DSA in `pub_key_cred_params` (or for assertions against existing classical credentials). Required by W3C WebAuthn Level 2/3 interoperability with current websites. |
| **SHA-256** | WebAuthn `clientDataHash` (`RustCryptoSha2::sha256`) and PRF salt hashing (`basepass_core::passkey::prf_inputs_from_raw_salts`) | Mandated verbatim by W3C WebAuthn §7.1 / §10.1.4 and CTAP2 (`clientDataHash` is 32-byte SHA-256). |
| **Ed25519 / ECDSA / RSA-SHA2 (OpenSSH)** | `IpcRequest::SshSign` (`ipc_server.rs` -> `basepass_ssh::sign_ssh_payload`) | External OpenSSH / Git `SSHSIG` protocol requirement; OpenSSH does not yet standardize ML-DSA userauth/SSHSIG signatures. Private key material never leaves desktop memory. |

---

## 8. Open Questions / Risks

1. **Integrator `Cargo.toml` update (`chacha20poly1305`):** Ensure `chacha20poly1305 = { workspace = true, optional = true }` and `"dep:chacha20poly1305"` are added to `crates/basepass-platform/Cargo.toml` (missing from the §6.1.3 prose summary) before running `cargo check`.
2. **Headless Linux wrap-key fallback permissions:** On headless Linux without D-Bus Secret Service, `PersistentIpcServerStore::load_or_create_default()` falls back to a `0o600` `desktop-ipc-wrap.key` file inside the `0o700` user config directory (per §6.1.2). On macOS and Windows, OS keystore failure remains strictly fail-closed (`SecuritySetup` error) with zero silent downgrade.
3. **Passkey multi-credential selection (`PasskeyGet`):** When multiple discoverable passkeys exist for the same `rp_id` and `allow_credential_ids_b64` is empty, `PasskeyAuthenticator::get_assertion` selects the first matching credential. A future wave can add an account-picker list inside the desktop approval dialog for multi-account discoverable sign-ins.
4. **Windows named-pipe test concurrency:** `ipc_hardening.rs` namespaces Windows test pipes with `std::process::id()` and distinct slugs per test so parallel `cargo test` execution cannot collide.
5. **Untested in this lane (NO-COMPILE):** Full workspace compilation, clippy (`-D warnings`), formatting (`cargo fmt --all -- --check`), iOS FFI desktop-crate isolation check, and runtime test execution remain for the Integrator Gate (§11).
