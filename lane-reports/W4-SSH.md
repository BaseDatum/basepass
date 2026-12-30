<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 4 Lane Report — W4-SSH (T18 Desktop OpenSSH Agent & Git Commit Signing)

## 1. Summary & Owned Files Written

Implemented the desktop OpenSSH agent and Git commit/tag signing crate (`basepass-ssh`, `#![forbid(unsafe_code)]`, 100% Rune-free) and its pure-Rust desktop approval adapter (`crates/basepass-app/src/desktop/ssh_agent.rs`), enforcing OS-level endpoint/peer isolation and mandatory fail-closed per-use owner approval on every signing operation.

### Files Created
- `crates/basepass-ssh/Cargo.toml`
- `crates/basepass-ssh/src/lib.rs`
- `crates/basepass-ssh/src/error.rs`
- `crates/basepass-ssh/src/keys.rs`
- `crates/basepass-ssh/src/agent.rs`
- `crates/basepass-ssh/src/git.rs`
- `crates/basepass-ssh/src/transport.rs`
- `crates/basepass-ssh/tests/ssh_agent_integration.rs`
- `crates/basepass-app/src/desktop/ssh_agent.rs`
- `lane-reports/W4-SSH.md`

### Files Modified / Deleted
- None (strictly respected Section 5 disjoint file ownership; zero edits outside `W4-SSH` owned paths).

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen signatures in Contract Section 6.3.1 (`basepass-ssh`) and Section 6.3.2 (`crates/basepass-app/src/desktop/ssh_agent.rs`) are implemented verbatim with **zero seam divergences**:

### `basepass-ssh` (Section 6.3.1)
- Constants:
  - `DEFAULT_SSH_AGENT_SOCKET_FILENAME: &str = "ssh-agent.sock"`
  - `SSHSIG_MAGIC_PREAMBLE: &[u8; 6] = b"SSHSIG"`
  - `GIT_SSHSIG_NAMESPACE: &str = "git"`
- Types & traits:
  - `SshAgentError` (`VaultLocked`, `KeyNotFound`, `UserDenied`, `InvalidKey(String)`, `PassphraseRequired`, `SigningFailed(String)`, `Transport(String)`, `Io(std::io::Error)`)
  - `SshSignPurpose` (`GitSigning`, `SshSig { namespace: String }`, `SshAuthentication`, `Unknown`, serde `tag = "kind", rename_all = "snake_case"`)
  - `SshPublicKeyEntry` (`item_id`, `title`, `algorithm`, `fingerprint`, `public_key_openssh`, `comment`, `key_blob`)
  - `SshSignedBlob` (`algorithm`, `signature_bytes`, `wire_signature`)
  - `SshSignApprovalRequest` (`item_id`, `key_title`, `fingerprint`, `algorithm`, `purpose`, `peer_pid`, `data_sha256_hex`)
  - `#[async_trait::async_trait] pub trait SshApprovalGate: Send + Sync` (`request_sign_approval`)
  - `SshAgentEndpoint` (`UnixPath(PathBuf)`, `NamedPipe(String)`, plus convenience `ssh_auth_sock_value()` and `Display`)
  - `BasePassSshAgent` (`new`, `with_peer_pid`, `impl ssh_agent_lib::agent::Session`)
  - `SshAgentServerHandle` (`start`, `endpoint`, `stop`, `Drop`)
- Functions:
  - `classify_ssh_sign_payload(data: &[u8]) -> SshSignPurpose`
  - `parse_vault_ssh_public_key(item_id: ItemId, title: &str, item: &SshKeyItem) -> Result<SshPublicKeyEntry, SshAgentError>`
  - `compute_ssh_fingerprint(public_key_openssh: &str) -> Result<String, SshAgentError>`
  - `sign_ssh_payload(item: &SshKeyItem, data: &[u8], flags: u32) -> Result<SshSignedBlob, SshAgentError>`
  - `default_ssh_agent_endpoint() -> Result<SshAgentEndpoint, SshAgentError>`
  - `render_git_ssh_signing_config(public_key_openssh: &str, allowed_signers_path: &Path, ssh_auth_sock: Option<&str>) -> String`
  - `render_allowed_signers(principal_email: &str, public_key_openssh: &str) -> Result<String, SshAgentError>`
  - `sign_git_sshsig(item: &SshKeyItem, payload: &[u8]) -> Result<String, SshAgentError>`
  - `verify_git_sshsig(public_key_openssh: &str, sshsig_pem: &str, payload: &[u8]) -> Result<(), SshAgentError>`
- Additional non-breaking re-exports: `pub use async_trait::async_trait;`, `pub use ssh_agent_lib;`, `pub use ssh_key;`.

### `basepass-app::desktop::ssh_agent` (Section 6.3.2)
- `DesktopSshAgentHandle::start(endpoint, vault_slot, inbox, approvals) -> Result<Self, SshAgentError>`
- `DesktopSshAgentHandle::endpoint(&self) -> &SshAgentEndpoint`
- `DesktopSshAgentHandle::stop(&mut self, inbox: &WorkerInbox)`
- Additional non-breaking helper: `pub fn format_ssh_approval_prompt(request_id: Uuid, req: &SshSignApprovalRequest) -> IpcApprovalPrompt`.

### Note on Upstream `ssh-agent-lib 0.6.0` Field Naming (No Seam Divergence)
- The contract doc comment on `SshPublicKeyEntry::key_blob` mentioned `SignRequest.pubkey`, whereas `ssh-agent-lib 0.6.0` names the field `SignRequest.credential` (`PublicCredential::Key(ssh_key::public::KeyData)`). Our `SshPublicKeyEntry` struct signature is unchanged, and `agent.rs` uses `request.credential.key_data()` verified against the real `ssh-agent-lib 0.6.0` source.

---

## 3. Dependency Asks (for Integrator)

### 3.1 Root `Cargo.toml` (`[workspace.dependencies]`)
Workspace member glob `"crates/*"` automatically includes `crates/basepass-ssh`. Add to `[workspace.dependencies]`:
```toml
basepass-ssh = { path = "crates/basepass-ssh" }
```

### 3.2 `crates/basepass-app/Cargo.toml` (`[dependencies]`)
Add (also requested by `W4-HARDEN` for `S6` `IpcRequest::SshSign`):
```toml
basepass-ssh.workspace = true
```
*(No `async-trait` dependency is needed in `basepass-app/Cargo.toml` because `basepass-ssh` re-exports `#[basepass_ssh::async_trait]`.)*

### 3.3 `crates/basepass-platform/Cargo.toml`
- **Zero dependency or source asks from `W4-SSH`.** `basepass-ssh` reuses `basepass_platform::ipc::{IpcEndpoint, PeerPolicy, default_ipc_endpoint, verify_peer_credentials}` directly under `#![forbid(unsafe_code)]`.

### 3.4 Isolation & License Check (`deny.toml`)
- `basepass-ffi` and `basepass-wasm` MUST NOT depend on `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, or `rsa`.
- All newly introduced third-party crates in `crates/basepass-ssh/Cargo.toml` have verified permissive licenses permitted by `deny.toml`:
  - `ssh-agent-lib = "0.6.0"` (`MIT OR Apache-2.0`)
  - `ssh-key = "0.6.7"` (`Apache-2.0 OR MIT`)
  - `rsa = "0.9.10"` (`MIT OR Apache-2.0`, already transitively required by `ssh-key 0.6.7` with `features = ["rsa"]`)
  - `futures = "0.3.34"`, `tokio-util = "0.7.20"`, `sha2 = "0.10.9"`, `hex = "0.4.3"`, `async-trait = "0.1.92"`, `interprocess = "2.4.11"`, `nix = "0.32.0"`, `widestring = "1.2.1"` (all already in workspace `Cargo.lock` / cache).

---

## 4. Glue / Cross-File Requests (for Integrator)

### 4.1 `crates/basepass-app/src/desktop/mod.rs`
1. Declare module:
   ```rust
   pub mod ssh_agent;
   ```
2. Handle `DesktopEvent::SshAgentStatus` in `apply_desktop_event`:
   ```rust
   DesktopEvent::SshAgentStatus {
       listening,
       endpoint_display,
       detail,
   } => {
       state.desktop.ssh_agent_listening = listening;
       state.desktop.ssh_agent_endpoint = endpoint_display;
       if let Some(msg) = detail
           && let Some(unlocked) = state.unlocked_mut()
       {
           unlocked.set_toast(msg, now, tx);
       }
   }
   ```

### 4.2 `crates/basepass-app/src/desktop_state.rs`
1. Add fields to `DesktopState` (and `fmt::Debug` for `DesktopState`):
   ```rust
   pub ssh_agent_listening: bool,
   pub ssh_agent_endpoint: Option<String>,
   ```
2. Add variants to `DesktopCommand` (and `fmt::Debug` for `DesktopCommand`):
   ```rust
   StartSshAgent,
   StopSshAgent,
   ```
3. Add variant to `DesktopEvent` (and `fmt::Debug` for `DesktopEvent`):
   ```rust
   SshAgentStatus {
       listening: bool,
       endpoint_display: Option<String>,
       detail: Option<String>,
   },
   ```

### 4.3 `crates/basepass-app/src/worker.rs`
1. Add field to `WorkerState`:
   ```rust
   ssh_agent: Option<crate::desktop::ssh_agent::DesktopSshAgentHandle>,
   ```
   (initialized to `None` in `run_worker_loop`).
2. Handle `DesktopCommand::StartSshAgent` and `DesktopCommand::StopSshAgent` in `handle_desktop_command`:
   ```rust
   DesktopCommand::StartSshAgent => {
       if state.ssh_agent.is_none() {
           match crate::desktop::ssh_agent::DesktopSshAgentHandle::start(
               None,
               Arc::clone(&state.shared_vault),
               inbox.clone(),
               Arc::clone(&state.ipc_approvals),
           ) {
               Ok(handle) => state.ssh_agent = Some(handle),
               Err(err) => {
                   inbox.push(WorkerEvent::Desktop(DesktopEvent::SshAgentStatus {
                       listening: false,
                       endpoint_display: None,
                       detail: Some(format!("OpenSSH agent failed to start: {err}")),
                   }));
               }
           }
       }
   }
   DesktopCommand::StopSshAgent => {
       if let Some(mut handle) = state.ssh_agent.take() {
           handle.stop(inbox);
       }
   }
   ```

### 4.4 `crates/basepass-app/src/main.rs`
In live mode only (never headless), dispatch `WorkerCommand::Desktop(DesktopCommand::StartSshAgent)` alongside `StartIpcServer`.

---

## 5. Crate APIs Verified vs Assumed

Every API used was verified directly against real crate source code (zero guessed APIs):

| Crate / Version | Verification Source | Key APIs Verified |
|---|---|---|
| `ssh-agent-lib 0.6.0` | Crates.io tarball source extracted to scratch | `agent::Session` (`request_identities`, `sign`, `handle`, mutation methods), `codec::Codec<Request, Response>`, `client::Client<Stream>`, `error::AgentError`, `proto::{Identity, SignRequest, PublicCredential, PrivateCredential, AddIdentity, RemoveIdentity, signature::{RSA_SHA2_256, RSA_SHA2_512}}`, `ssh_encoding::Encode` |
| `ssh-key 0.6.7` | Crates.io tarball source extracted to scratch | `PublicKey::{from_openssh, to_openssh, to_bytes, fingerprint, algorithm, comment, key_data, verify}`, `PrivateKey::{from_openssh, is_encrypted, decrypt, encrypt, random, to_openssh, key_data, public_key}`, `Signature::{new, as_bytes, algorithm, TryFrom<&[u8]>}`, `SshSig::{sign, signed_data, new, from_pem, to_pem}`, `Algorithm`, `EcdsaCurve`, `HashAlg`, `LineEnding`, `private::{KeypairData, RsaKeypair}`. **Caught upstream bug:** `TryFrom<&RsaKeypair> for rsa::RsaPrivateKey` passes `[p, p]` instead of `[p, q]`; worked around cleanly using `rsa 0.9.10` directly! |
| `rsa 0.9.10` | Crates.io tarball source extracted to scratch | `RsaPrivateKey::from_components`, `BigUint::try_from(&Mpint)`, `traits::PublicKeyParts::size`, `pkcs1v15::SigningKey::<Sha256|Sha512>`, `signature::{Signer, Verifier, SignatureEncoding}` |
| `interprocess 2.4.11` | `~/.cargo/registry/src/index.crates.io-*/interprocess-2.4.11` | `local_socket::tokio::{prelude::*, Listener, Stream}`, `ListenerOptions`, `GenericFilePath`, `GenericNamespaced`, `os::unix::local_socket::ListenerOptionsExt`, `os::windows::local_socket::ListenerOptionsExt`, `os::windows::security_descriptor::SecurityDescriptor::deserialize` |
| `async-trait 0.1.92` | `~/.cargo/registry/src/index.crates.io-*/async-trait-0.1.92` | Proc-macro expansion emits stdlib-only types so `#[basepass_ssh::async_trait]` works in downstream crates without direct `async-trait` dep |
| `basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-platform`, `basepass-app` | Local workspace `crates/` source | `SshKeyItem`, `SshKeyType`, `VaultItem`, `ItemMetadata`, `ItemPayload`, `ItemContent`, `ItemId`, `ItemType`, `SecretString`, `ExposeSecret`, `BasePassVault`, `VaultStore`, `ItemFilter`, `VaultOpenOptions`, `VaultProfile`, `ipc::{default_ipc_endpoint, IpcEndpoint, PeerPolicy, verify_peer_credentials}`, `IpcApprovalBridge`, `IpcApprovalPrompt`, `WorkerInbox`, `WorkerEvent`, `DesktopEvent` |

---

## 6. Tests Written

### Unit Tests
1. `crates/basepass-ssh/src/transport.rs`:
   - `windows_pipe_name_normalization_and_validation`: validates `\\.\pipe\...` and bare pipe normalization, `basepass-ipc-<SID>` -> `\\.\pipe\basepass-ssh-agent-<SID>` derivation, and rejection of empty, backslash-containing, slash-containing, or `..` traversal names.
2. `crates/basepass-app/src/desktop/ssh_agent.rs`:
   - `approval_prompt_formats_git_signing_with_pid_and_fingerprint`: asserts Git signing prompt includes peer PID, purpose, key title, algorithm, SHA-256 fingerprint, truncated payload SHA-256 digest, and zero SAS/cloud banners.
   - `approval_prompt_formats_ssh_auth_without_pid`: asserts SSH userauth prompt formatting when `peer_pid` is `None`.

### Integration Tests (`crates/basepass-ssh/tests/ssh_agent_integration.rs`)
1. `ed25519_ecdsa_and_rsa_keys_parse_fingerprint_and_sign_with_rfc8332_flags`:
   - Verifies Ed25519, passphrase-encrypted ECDSA P-256, and RSA-3072 parsing, SHA-256 fingerprinting, key blob matching, passphrase-required error (`PassphraseRequired`), wrong-passphrase error redaction (never leaks passphrase), tampered-fingerprint rejection, RFC 8332 `RSA_SHA2_256` / `RSA_SHA2_512` flag honoring, zero SHA-1 downgrade on `flags == 0`, and cryptographic verification of all wire signatures.
2. `classify_sign_payload_distinguishes_git_sshsig_other_sshsig_userauth_and_unknown`:
   - Verifies `"git"` `SSHSIG` -> `GitSigning`, `"file"` `SSHSIG` -> `SshSig { namespace: "file" }`, RFC 4252 §7 `SSH_MSG_USERAUTH_REQUEST` `"publickey"` -> `SshAuthentication`, and truncated/arbitrary bytes -> `Unknown`.
3. `git_sshsig_sign_verify_and_config_helpers`:
   - Verifies `sign_git_sshsig` + `verify_git_sshsig` round-trip for both Ed25519 and RSA-3072, tamper and wrong-key rejection, `render_allowed_signers` canonical output and injection rejection (newlines/quotes/empty), and `render_git_ssh_signing_config` output.
4. `default_ssh_agent_endpoint_resolves_for_desktop_os`:
   - Verifies default endpoint resolves to `.../ssh-agent.sock` on Unix and `\\.\pipe\basepass-ssh-agent-S-...` on Windows.
5. `ssh_agent_server_end_to_end_approval_denial_lock_and_socket_permissions`:
   - End-to-end test over real OS Unix socket / Windows named pipe against a real `BasePassVault`: verifies `0700` dir / `0600` socket permissions on Unix, `request_identities` listing active keys while omitting trashed keys, approved Git `SSHSIG` signing with exact `SshSignApprovalRequest` metadata (`item_id`, `key_title`, `fingerprint`, `algorithm`, `GitSigning`, `peer_pid`, `data_sha256_hex`) and cryptographic signature verification, fail-closed denial, fail-closed rejection of `add_identity`/`remove_identity`/`remove_all_identities`, vault lock returning empty identities and refusing sign without prompting, vault unlock restoring identities and encrypted ECDSA signing, and clean socket removal on `stop()`.

---

## 7. Post-Quantum

### Post-Quantum / Grover-Safe Primitives Protecting SSH Keys
- **Vault at rest & sync:** All `SshKeyItem` private keys and passphrases are encrypted inside BasePass's `VaultItemKey` / `ItemKey` hierarchy (`XChaCha20-Poly1305` 256-bit AEAD, `BLAKE3`, `Argon2id`) and synced over Private Base's hybrid PQ CRDT transport (`X-Wing` + `ML-DSA-65 + Ed25519`, `AES-256-GCM-SIV`).
- **Desktop IPC forwarding (`W4-HARDEN` `IpcRequest::SshSign`):** Calls `basepass_ssh::sign_ssh_payload` over the post-quantum X-Wing mutual-authenticated, XChaCha20-Poly1305 encrypted local IPC channel; private key material never leaves the desktop process.
- **No legacy SHA-1 downgrade:** Deprecated DSA (`ssh-dss`) and legacy SHA-1 RSA (`ssh-rsa`) signatures are never produced; RSA signing strictly uses RFC 8332 `rsa-sha2-256` or `rsa-sha2-512` (defaulting to `rsa-sha2-512` when `flags == 0`), and `SSHSIG` uses `SHA-512`.

### Still Classical (Approved External Standard Exceptions)

| Primitive | Where Used | External Standard / Hardware Reason |
|---|---|---|
| `ssh-ed25519` (Ed25519) | `keys.rs`, `agent.rs`, `git.rs` | Mandated by OpenSSH (`RFC 8709`) and Git SSH commit/tag signing (`gpg.format = ssh`, GitHub/GitLab/Gitea `SSHSIG`). OpenSSH does not yet standardize a post-quantum user-key signature algorithm (only PQ key exchange `mlkem768x25519-sha256` for transport, handled by the `ssh` client itself). |
| `ecdsa-sha2-nistp256/384/521` (ECDSA) | `keys.rs`, `agent.rs`, `git.rs` | Mandated by OpenSSH (`RFC 5656`) and Git `SSHSIG` for interoperability with existing SSH servers and Git forges. |
| `rsa-sha2-256` / `rsa-sha2-512` (RSASSA-PKCS1-v1_5, >=2048-bit) | `keys.rs`, `agent.rs`, `git.rs` | Mandated by OpenSSH (`RFC 8332`) and Git `SSHSIG` for legacy enterprise SSH hosts that require RSA keys. |
| `bcrypt-pbkdf` + OpenSSH PEM cipher (`aes256-ctr` / `aes256-gcm` / `chacha20-poly1305`) | `keys.rs` (`ssh_key::PrivateKey::decrypt`) | Required by OpenSSH `PROTOCOL.key` format to decrypt imported passphrase-protected OpenSSH private keys transiently in RAM before signing. |
| `SHA-256` / `SHA-512` | `keys.rs`, `agent.rs`, `git.rs` | Required by OpenSSH key fingerprints (`SHA256:...`), `PROTOCOL.sshsig` message pre-hashing (`HashAlg::Sha512`), and approval-prompt payload digest display (`data_sha256_hex`). |

---

## 8. Open Questions / Risks

1. **Upstream `ssh-key 0.6.7` RSA CRT bug (mitigated):** Verified in `ssh-key-0.6.7/src/private/rsa.rs` that `TryFrom<&RsaKeypair> for rsa::RsaPrivateKey` passes `[p, p]` instead of `[p, q]`. `basepass-ssh` works around this cleanly in `keys::sign_rsa_with_hash` (used by both `sign_ssh_payload` and `sign_git_sshsig`) by constructing `rsa::RsaPrivateKey::from_components(n, e, d, vec![p, q])` directly via audited `rsa 0.9.10`.
2. **Isolated `ed25519-dalek 2.x` alongside workspace `3.0` (accepted per Section 12 Ruling #1):** `ssh-agent-lib 0.6.0` depends on `ssh-key 0.6.x` (`ed25519-dalek 2.x`), isolated strictly inside desktop `basepass-ssh` / `basepass-app` and never pulled into `basepass-ffi` or `basepass-wasm`. Upgrade to `ssh-agent-lib 0.7+` + `ssh-key 0.7` once upstream releases a `0.7`-compatible version.
3. **Windows named pipe default vs built-in OpenSSH service (accepted per Section 12 Ruling #2):** Defaults to `\\.\pipe\basepass-ssh-agent-<SID>` with protected user-only SDDL DACL `D:P(A;;GA;;;<USER_SID>)` to avoid colliding with Microsoft's built-in `ssh-agent` service, while accepting explicit overrides (e.g. `SshAgentEndpoint::NamedPipe(r"\\.\pipe\openssh-ssh-agent".into())`).
4. **FIDO2 hardware security-key SSH keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`):** Explicitly rejected with a clear `InvalidKey` error rather than silently failing or attempting software signing; hardware CTAP2 SSH agent signing is deferred to a future wave.
5. **No-compile lane:** All code and tests were statically verified against exact local workspace sources and extracted `ssh-agent-lib 0.6.0` / `ssh-key 0.6.7` / `rsa 0.9.10` / `interprocess 2.4.11` sources without running `cargo`; the Integrator Gate will execute `cargo check`, `cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --all -- --check`.
