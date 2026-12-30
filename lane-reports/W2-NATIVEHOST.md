<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-NATIVEHOST

**Board task(s):** BP-37
**Contract:** `docs/contracts/wave-2.md`

## 1. Files Written

- `crates/basepass-native-host/Cargo.toml` — Library + binary crate manifest for `basepass-native-host` (Rune-free, zero GUI deps, zero store/SQLite deps, desktop-gated `dirs`).
- `crates/basepass-native-host/src/lib.rs` — Crate root (`#![forbid(unsafe_code)]`), exporting `bridge`, `framing`, `manifest`, `NATIVE_HOST_NAME = "io.basepass.native_host"`, and `MAX_NATIVE_FRAME_BYTES = 1024 * 1024`.
- `crates/basepass-native-host/src/framing.rs` — Standard Chrome/Firefox/Edge 4-byte native-endian (`u32::from_ne_bytes` / `to_ne_bytes`) length-prefixed framing (`read_native_frame`, `write_native_frame`) bounded at 1 MiB with clean `Ok(None)` EOF handling, truncated header/payload rejection, bounded initial read allocation, and unit + `proptest` fuzz tests.
- `crates/basepass-native-host/src/bridge.rs` — Authenticated WebExtension-to-`basepass-app` IPC bridge over `basepass-platform::ipc` + `basepass-ipc` using post-quantum X-Wing pairing (`pair_client_over_connection` and two-step `pair_start`/`pair_finish`) and forward-secret XChaCha20-Poly1305 sessions, rejecting unpaired/revoked extensions with `IpcErrorCode::PairingRequired` / `NotPaired`, plus atomic `0600` (Unix) / user-only ACL (Windows) `native-host-pairing.json` credential storage with `SecretString`/`Zeroizing` secret hygiene and redacted `Debug`.
- `crates/basepass-native-host/src/manifest.rs` — WebExtension native messaging host manifest rendering (`render_chromium_manifest`, `render_firefox_manifest`, `render_manifest_for_browser`), hermetic installer/uninstaller (`install_manifests`, `uninstall_manifests`) using all exact Section 8.2 Linux/macOS/Windows paths, Windows `.reg` generator (`render_windows_reg_script`), and safe `#[cfg(windows)]` `reg.exe` HKCU registration (`register_windows_hkcu_key`).
- `crates/basepass-native-host/src/main.rs` — `#![forbid(unsafe_code)]` binary entrypoint wiring `stdin`/`stdout` native messaging framing to `NativeHostBridge` on a lightweight current-thread Tokio runtime with clean EOF exit (`ExitCode::SUCCESS`) and `stderr`-only sanitized error reporting.
- `crates/basepass-native-host/tests/native_host_integration.rs` — End-to-end integration tests over real local IPC listeners (`IpcListener` + `ServerPairingTransport` + `AuthenticatedServerChannel`) proving framing, X-Wing pairing, unpaired/revoked/denied rejection, encrypted RPC forwarding, reconnect-on-restart, and desktop installer manifest + Windows `.reg` workflows.
- `crates/basepass-cli/src/browser.rs` — `clap` `BrowserArgs` / `BrowserCommand::Install` and `run_browser_command` implementing `bp browser install [--binary <PATH>] [--browser <NAME>...]` with unit tests.

## 2. Public API Exposed

### `basepass_native_host` (`crates/basepass-native-host/src/lib.rs`)
- `pub const NATIVE_HOST_NAME: &str = "io.basepass.native_host";`
- `pub const MAX_NATIVE_FRAME_BYTES: usize = 1024 * 1024;`
- `pub mod framing;`
- `pub mod bridge;`
- `pub mod manifest;`

### `basepass_native_host::framing` (`crates/basepass-native-host/src/framing.rs`)
- `pub const NATIVE_LENGTH_PREFIX_BYTES: usize = 4;`
- `pub fn read_native_frame<R: std::io::Read>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>>;`
- `pub fn write_native_frame<W: std::io::Write>(writer: &mut W, payload: &[u8]) -> std::io::Result<()>;`

### `basepass_native_host::manifest` (`crates/basepass-native-host/src/manifest.rs`)
- `pub const NATIVE_HOST_MANIFEST_FILENAME: &str = "io.basepass.native_host.json";`
- `pub const NATIVE_HOST_DESCRIPTION: &str = "BasePass native messaging host";`
- `pub const DEFAULT_CHROME_EXTENSION_ID: &str = "bapebapebapebapebapebapebapebape";`
- `pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "basepass@basepass.app";`
- `pub enum BrowserTarget { Chrome, Chromium, Brave, Edge, Firefox }` (`ALL`, `as_str`, `is_firefox`, `windows_registry_key`, `Display`, `FromStr`)
- `pub enum ManifestOs { Linux, MacOs, Windows }` (`current`)
- `pub struct ManifestInstallConfig { pub binary_path: PathBuf, pub chrome_extension_ids: Vec<String>, pub firefox_extension_ids: Vec<String> }` (`default_for_binary`)
- `pub struct InstalledManifest { pub browser: BrowserTarget, pub manifest_path: PathBuf }`
- `pub fn render_chromium_manifest(cfg: &ManifestInstallConfig) -> serde_json::Value;`
- `pub fn render_firefox_manifest(cfg: &ManifestInstallConfig) -> serde_json::Value;`
- `pub fn render_manifest_for_browser(browser: BrowserTarget, cfg: &ManifestInstallConfig) -> serde_json::Value;`
- `pub fn manifest_relative_path(browser: BrowserTarget, os: ManifestOs) -> PathBuf;`
- `pub fn install_manifests(targets: &[BrowserTarget], cfg: &ManifestInstallConfig, override_root: Option<&Path>) -> std::io::Result<Vec<InstalledManifest>>;`
- `pub fn uninstall_manifests(targets: &[BrowserTarget], override_root: Option<&Path>) -> std::io::Result<Vec<PathBuf>>;`
- `pub fn render_windows_reg_script(installed: &[InstalledManifest]) -> String;`
- `#[cfg(windows)] pub fn register_windows_hkcu_key(browser: BrowserTarget, manifest_path: &Path) -> std::io::Result<()>;`

### `basepass_native_host::bridge` (`crates/basepass-native-host/src/bridge.rs`)
- `pub const PAIRING_CREDENTIALS_FILENAME: &str = "native-host-pairing.json";`
- `pub const PAIRING_CREDENTIALS_DIR_NAME: &str = "basepass";`
- `pub const DEFAULT_CLIENT_LABEL: &str = "BasePass Browser Extension";`
- `pub enum BridgeError { Io(std::io::Error), Transport(IpcTransportError), Protocol(IpcError), Json(serde_json::Error), Credentials(String) }` (`to_error_code`)
- `pub enum HostControlRequest { HostInfo, Pair { client_label: Option<String> }, PairStart { client_label: Option<String> }, PairFinish, Unpair }`
- `pub enum HostControlResponse { HostInfo { host_name, protocol_version, kem_alg_id, aead_alg_id, paired, client_id, client_label }, PairChallenge { code }, PairComplete { client_id, label, code }, Unpaired }`
- `pub enum NativeHostRequest { Control(HostControlRequest), Ipc(Box<IpcRequest>) }`
- `pub enum NativeHostResponse { Control(HostControlResponse), Ipc(Box<IpcResponse>) }` (`as_ipc`, `as_control`)
- `pub struct NativeRequestEnvelope { pub id: Option<u64>, pub request: NativeHostRequest }`
- `pub struct NativeResponseEnvelope { pub id: Option<u64>, pub response: NativeHostResponse }`
- `pub fn default_pairing_credentials_path() -> std::io::Result<PathBuf>;`
- `pub fn save_pairing_credentials(path: &Path, creds: &ClientCredentials) -> Result<(), BridgeError>;`
- `pub fn load_pairing_credentials(path: &Path) -> Result<Option<ClientCredentials>, BridgeError>;`
- `pub fn delete_pairing_credentials(path: &Path) -> std::io::Result<()>;`
- `pub struct BridgeConfig { pub endpoint: IpcEndpoint, pub credentials_path: PathBuf, pub default_client_label: String }` (`new`, `default_for_current_os`)
- `pub struct NativeHostBridge` (`new`, `is_paired`, `client_id`, `pending_pairing_code`, `config`, `close`, `pair`, `pair_start`, `pair_finish`, `unpair`, `send_ipc_request`, `handle_envelope`, `handle_raw_frame`, `serve_io`, `Drop`)

### `basepass-cli` (`crates/basepass-cli/src/browser.rs`)
- `#[derive(Debug, clap::Args)] pub struct BrowserArgs { #[command(subcommand)] pub command: BrowserCommand }`
- `#[derive(Debug, clap::Subcommand)] pub enum BrowserCommand { Install { #[arg(long)] binary: Option<PathBuf>, #[arg(long = "browser")] browsers: Vec<String> } }`
- `pub fn run_browser_command(args: BrowserArgs) -> Result<(), String>;`

## 3. Dependencies (with Exact Versions)

### `crates/basepass-native-host/Cargo.toml`
- `base64 = "0.23.1"` (`workspace = true`) — unpadded base64 encoding/decoding for `native-host-pairing.json` key material and server fingerprint.
- `basepass-crypto` (`workspace = true`) — `SecretString`, `ExposeSecret`, `REDACTED`, and `serde_helpers::secret_string`.
- `basepass-ipc` (`workspace = true`) — X-Wing pairing state machine, `IpcRequest`/`IpcResponse`/`IpcErrorCode`, `ClientCredentials`, `PairingKey`, `PairingCode`, algorithm constants.
- `basepass-platform` (`path = "../basepass-platform"`) — `IpcEndpoint`, `default_ipc_endpoint`, `IpcConnection`, `AuthenticatedClientChannel`, `pair_client_over_connection`, `IpcTransportError` (plus `IpcListener`, `AuthenticatedServerChannel`, `ServerPairingTransport` in integration tests).
- `serde = "1.0.230"` (`workspace = true`, `features = ["derive"]`) — JSON envelope and credentials serialization.
- `serde_json = "1.0.157"` (`workspace = true`) — native messaging JSON codec and manifest rendering.
- `thiserror = "2.0.21"` (`workspace = true`) — `BridgeError` derive.
- `tokio = "1.54.2"` (`workspace = true`) — current-thread async runtime for `basepass-platform::ipc` socket/pipe transport and `#[tokio::test]` tests.
- `uuid = "1.29.3"` (`workspace = true`, `features = ["v7", "serde"]`) — `client_id` / `vault_id` / `item_id` handling.
- `zeroize = "1.9.2"` (`workspace = true`, `features = ["derive"]`) — `Zeroizing` buffers for raw native messaging frames and serialized credentials.
- `dirs = "7.0.0"` (`[target.'cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))'.dependencies]`) — desktop `$HOME` / `$XDG_CONFIG_HOME` / `%APPDATA%` / `%LOCALAPPDATA%` resolution.
- Dev-dependencies: `proptest = "1.12.0"` (`workspace = true`), `tempfile = "3.27.0"`.

### `crates/basepass-cli/src/browser.rs` (unowned `Cargo.toml`; see Section 7)
- `clap = "4.6.10"` (already in `crates/basepass-cli/Cargo.toml`, `features = ["derive"]`).
- `basepass-native-host` (requested in Section 7 for `crates/basepass-cli/Cargo.toml`).

## 4. Crate APIs Read vs Assumed

- **Verified from source:**
  - `crates/basepass-ipc/src/{lib,messages,error,crypto,pairing,codec,serde_secret}.rs` — `PROTOCOL_VERSION`, `KEM_ALG_XWING_V1`, `AEAD_ALG_XCHACHA20_POLY1305_V1`, `MAX_CLIENT_LABEL_BYTES`, `IpcRequest`, `IpcResponse`, `IpcError`, `IpcErrorCode`, `ClientCredentials`, `PairingKey::{from_bytes, generate, expose_bytes}`, `PairingCode::{formatted, as_u32}`, `ClientPairing::{start, handle_challenge, handle_complete}`, `XWingKeypair::generate`, `InMemoryPairedClientStore::{new, insert, revoke}`, `generate_client_id`.
  - `crates/basepass-platform/src/ipc/{mod,security}.rs` — `IpcEndpoint`, `default_ipc_endpoint`, `IpcListener::bind`, `IpcConnection::{connect, send_wire, recv_wire}`, `AuthenticatedClientChannel::{connect, request, close}`, `AuthenticatedServerChannel::{accept, recv_request, send_response, close}`, `pair_client_over_connection`, `ServerPairingTransport::{begin, prompt, approve_and_finish, reject}`, `IpcTransportError`.
  - `crates/basepass-crypto/src/secret.rs` — `ExposeSecret`, `REDACTED`, `SecretString`, `serde_helpers::secret_string`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/dirs-7.0.0/src/lib.rs` — `home_dir`, `config_dir`, `data_local_dir`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/base64-0.23.1/src/engine/general_purpose/mod.rs` — `Engine`, `STANDARD_NO_PAD`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/clap-4.6.10/src/lib.rs` — `clap::{Args, Subcommand, Parser}`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.54.2/src/runtime/builder.rs` — `tokio::runtime::Builder::new_current_thread`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/zeroize-1.9.2/src/lib.rs` — `Zeroize`, `Zeroizing`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde_json-1.0.157/src/macros.rs` — `serde_json::json!`, `Value`, `to_vec`, `to_vec_pretty`, `to_string_pretty`, `from_slice`, `from_str`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tempfile-3.27.0/src/lib.rs` — `tempfile::tempdir`.
  - `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/proptest-1.12.0/src/lib.rs` — `proptest!`, `ProptestConfig`, `collection::vec`, `any`.
- **Assumed / unverified:**
  - None (no Private Base or Rune crates are used in this lane; every workspace and third-party API called was verified directly from source).

## 5. Tests Written

- **`crates/basepass-native-host/src/framing.rs` (unit + proptest, BP-37 Done-When #1):**
  - `roundtrip_single_and_multiple_frames_with_clean_eof` — verifies multi-frame stream decoding and `Ok(None)` clean EOF shutdown.
  - `uses_native_endian_u32_length_prefix` — verifies exact 4-byte `u32::to_ne_bytes()` prefix encoding.
  - `clean_eof_on_empty_stream_returns_none` — verifies immediate EOF returns `Ok(None)`.
  - `truncated_header_returns_unexpected_eof` — verifies 1-, 2-, and 3-byte truncated prefixes return `UnexpectedEof`.
  - `truncated_payload_returns_unexpected_eof` — verifies truncated bodies (including advertised 1 MiB header with tiny body) fail cleanly without over-allocating.
  - `exact_max_frame_size_roundtrips_cleanly` — verifies exact 1 MiB (`1_048_576`-byte) frame succeeds.
  - `oversized_frame_rejected_on_read_and_write` — verifies `1 MiB + 1` and `u32::MAX` lengths fail with `InvalidData` before allocation/writes.
  - `handles_byte_by_byte_reads_and_interrupted_errors` — verifies 1-byte reads with `ErrorKind::Interrupted` retries.
  - `prop_roundtrip_arbitrary_payloads_with_chunked_reads` (`proptest`) — fuzzes arbitrary multi-frame streams and chunk sizes.
  - `prop_read_native_frame_never_panics_on_arbitrary_bytes` (`proptest`) — fuzzes arbitrary byte sequences against `read_native_frame`.
- **`crates/basepass-native-host/src/manifest.rs` (unit, BP-37 Done-When #3):**
  - `render_chromium_manifest_formats_allowed_origins_without_double_prefix` — verifies Chromium manifest schema (`allowed_origins`, `type: "stdio"`, `name: "io.basepass.native_host"`).
  - `render_firefox_manifest_uses_allowed_extensions_only` — verifies Firefox manifest schema (`allowed_extensions`, no `allowed_origins`).
  - `canonical_relative_paths_match_contract_section_8_2_verbatim` — verifies all 5 Linux paths, all 5 macOS paths, and Windows HKCU registry keys verbatim against Section 8.2.
  - `install_and_uninstall_manifests_hermetically_in_override_root` — verifies hermetic manifest install/parse/uninstall across all 5 browsers.
  - `install_manifests_rejects_empty_binary_path` — verifies input validation.
  - `render_windows_reg_script_escapes_backslashes_and_lists_hkcu_keys` — verifies Windows `.reg` output escaping and HKCU keys.
  - `browser_target_from_str_parses_aliases_and_rejects_unknown` — verifies CLI browser target parsing.
- **`crates/basepass-native-host/src/bridge.rs` (unit, BP-37 Done-When #2):**
  - `pairing_credentials_roundtrip_and_strict_unix_permissions` — verifies `native-host-pairing.json` round-trip plus `0600` file / `0700` dir modes on Unix.
  - `load_pairing_credentials_rejects_world_readable_file` (`#[cfg(unix)]`) — verifies overly permissive (`0644`) credential files are rejected.
  - `debug_output_redacts_pairing_key_material` — verifies `Debug` output on `StoredPairingFile` and `NativeHostBridge` never leaks `PairingKey` bytes.
  - `unpaired_bridge_rejects_vault_requests_with_pairing_required` — verifies unpaired extensions receive `IpcErrorCode::PairingRequired` before touching IPC.
  - `host_info_reports_pq_algorithm_ids_and_pairing_state` — verifies `host_info` advertises `KEM_ALG_XWING_V1 = 0x01` and `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`.
  - `malformed_json_and_empty_frames_return_invalid_frame_error` — verifies structured error responses on bad input frames.
- **`crates/basepass-native-host/tests/native_host_integration.rs` (integration, BP-37 Done-When #1–#3):**
  - `full_xwing_two_step_pairing_and_encrypted_ipc_forwarding_over_native_framing` — proves pre-pair rejection (`PairingRequired`), two-step X-Wing SAS pairing (`pair_start`/`pair_finish`), credential reload across bridge restart, encrypted `Ping`/`Status`/`TotpCode` forwarding over framed native messaging, and clean EOF shutdown.
  - `single_shot_pair_and_revoked_extension_rejection` — proves `pair_client_over_connection` SAS matching and rejection with `IpcErrorCode::NotPaired` after server-side revocation.
  - `unpaired_process_with_bogus_credentials_rejected_before_vault_command` — proves an unpaired process presenting forged credentials is rejected with `IpcErrorCode::NotPaired` before any vault command executes.
  - `pairing_denied_by_desktop_leaves_host_unpaired` — proves `ServerPairingTransport::reject` maps to `IpcErrorCode::UserDenied` and writes no credentials file.
  - `reconnects_automatically_after_desktop_closes_idle_connection` — proves transparent X-Wing session re-establishment after desktop restart.
  - `desktop_installer_manifest_lifecycle_and_windows_reg_script` — proves end-to-end installer manifest creation, Windows `.reg` output, and clean uninstall.
- **`crates/basepass-cli/src/browser.rs` (unit, BP-37 Done-When #3):**
  - `clap_parses_browser_install_defaults_and_options` — verifies `clap` parsing for `browser install` defaults and `--binary`/`--browser` flags.
  - `resolve_targets_defaults_to_all_and_deduplicates` — verifies default all-browsers expansion and comma/repeated deduplication.
  - `resolve_targets_rejects_unknown_browser` — verifies actionable error on unsupported browser name.
  - `run_browser_install_writes_manifests_hermetically` — verifies hermetic manifest installation into an isolated temp root.

## 6. Post-Quantum

- **PQ / quantum-safe primitives used:**
  - **X-Wing (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`)** via `basepass-ipc` (`ClientPairing`, `ClientHandshake`) and `basepass-platform::ipc` (`pair_client_over_connection`, `AuthenticatedClientChannel`) for both browser-extension pairing (overriding BP-37 board brief's classical X25519 note per Contract Section 3.1) and per-connection forward-secret session establishment.
  - **XChaCha20-Poly1305 (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`)** and **256-bit BLAKE3** via `basepass-ipc` for session frame encryption, KDFs, SAS derivation, and transcript MACs.
  - Zeroization of raw framed JSON buffers, serialized credential bytes, and ephemeral X-Wing/session keys via `zeroize::Zeroizing`, `SecretString`, and `AuthenticatedClientChannel::close` on EOF/`Drop`.
- **Still classical (with reasons):**
  - None — no classical asymmetric or legacy cryptography is performed in this lane (any WebAuthn or OpenSSH RPC fields relayed transparently inside `IpcRequest`/`IpcResponse` are defined by external W3C WebAuthn / OpenSSH standards and handled outside `basepass-native-host`).

## 7. Requests for Unowned Files

*(Owner Private Base project note: `basepass-native-host` and `crates/basepass-cli/src/browser.rs` are strictly local WebExtension framing/IPC bridge and manifest-registration components with no Private Base SDK dependency and no network/auth calls, so no Private Base `app_id`, publishable key, or auth issuer constant is needed or invented in this lane.)*

1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   Add workspace dependency entries for `basepass-platform` and `basepass-native-host`:
   ```toml
   basepass-platform = { path = "crates/basepass-platform" }
   basepass-native-host = { path = "crates/basepass-native-host" }
   ```
   *(Optional: once `basepass-platform` is in root `[workspace.dependencies]`, `crates/basepass-native-host/Cargo.toml` can optionally switch `basepass-platform = { path = "../basepass-platform" }` to `basepass-platform.workspace = true`.)*

2. **`crates/basepass-cli/Cargo.toml`:**
   Add `basepass-native-host.workspace = true` under `[dependencies]`:
   ```toml
   [dependencies]
   basepass-ipc.workspace = true
   basepass-native-host.workspace = true
   clap.workspace = true
   ```

3. **`crates/basepass-cli/src/main.rs`:**
   Wire `mod browser;` into `Command` and `main()`:
   ```rust
   mod browser;
   ```
   Add variant to `enum Command`:
   ```rust
   /// Register WebExtension native messaging host manifests.
   Browser(browser::BrowserArgs),
   ```
   Handle it in `main()` (exiting non-zero on `Err`):
   ```rust
   Some(Command::Browser(args)) => {
       if let Err(err) = browser::run_browser_command(args) {
           eprintln!("basepass: {err}");
           std::process::exit(1);
       }
   }
   ```
