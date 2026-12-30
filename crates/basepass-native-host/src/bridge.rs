// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WebExtension-to-BasePass authenticated IPC bridge and pairing credential store.
//!
//! Bridges framed WebExtension JSON messages to the local `basepass-app` desktop process
//! over [`basepass_platform::ipc`] using Wave 1's post-quantum **X-Wing**
//! (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`) pairing ceremony and forward-secret
//! **XChaCha20-Poly1305** (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`) encrypted sessions.
//!
//! Security invariants:
//! - Unpaired extensions are rejected with [`IpcErrorCode::PairingRequired`] (no stored
//!   credentials) or [`IpcErrorCode::NotPaired`] (rejected/revoked by `basepass-app`) before
//!   any vault command executes.
//! - Long-term [`PairingKey`] bytes never leave `basepass-native-host` to the browser
//!   extension, are persisted to `native-host-pairing.json` with strict `0600` permissions
//!   on Unix (inside a `0700` directory) and user-only ACLs on Windows, and are zeroized in
//!   memory on drop.
//! - Serialized request/response JSON buffers are held in [`Zeroizing`] and wiped on drop.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use basepass_crypto::secret::{
    ExposeSecret, REDACTED, SecretString, serde_helpers as crypto_secret_serde,
};
use basepass_ipc::{
    AEAD_ALG_XCHACHA20_POLY1305_V1, ClientCredentials, ClientPairing, IpcError, IpcErrorCode,
    IpcRequest, IpcResponse, KEM_ALG_XWING_V1, PROTOCOL_VERSION, PairingCode, PairingKey,
    generate_client_id,
};
use basepass_platform::ipc::{
    AuthenticatedClientChannel, IpcConnection, IpcEndpoint, IpcTransportError,
    default_ipc_endpoint, pair_client_over_connection,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::framing::{read_native_frame, write_native_frame};
use crate::{MAX_NATIVE_FRAME_BYTES, NATIVE_HOST_NAME};

/// Filename for persisted native-host pairing credentials (`native-host-pairing.json`).
pub const PAIRING_CREDENTIALS_FILENAME: &str = "native-host-pairing.json";

/// Subdirectory under the user config directory storing `native-host-pairing.json`.
pub const PAIRING_CREDENTIALS_DIR_NAME: &str = "basepass";

/// Default human-readable client label shown in the desktop pairing confirmation modal.
pub const DEFAULT_CLIENT_LABEL: &str = "BasePass Browser Extension";

/// Errors raised by native-host bridge setup, credential persistence, or IPC operations.
#[derive(Debug, Error)]
pub enum BridgeError {
    /// Underlying filesystem or stream I/O error.
    #[error("native host I/O error: {0}")]
    Io(#[from] io::Error),

    /// Local socket / named pipe transport or OS peer credential error.
    #[error("IPC transport error: {0}")]
    Transport(#[from] IpcTransportError),

    /// `basepass-ipc` protocol, pairing, or session error.
    #[error("IPC protocol error: {0}")]
    Protocol(#[from] IpcError),

    /// JSON serialization or deserialization error.
    #[error("native host JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Pairing credentials file is corrupted, version-mismatched, or has unsafe permissions.
    #[error("invalid pairing credentials store: {0}")]
    Credentials(String),
}

impl BridgeError {
    /// Map this error into a wire-safe [`IpcErrorCode`] suitable for returning to the extension.
    #[must_use]
    pub fn to_error_code(&self) -> IpcErrorCode {
        match self {
            Self::Protocol(err) => err.error_code(),
            Self::Transport(err) => transport_error_code(err),
            Self::Json(_) => IpcErrorCode::InvalidFrame,
            Self::Credentials(_) => IpcErrorCode::PairingFailed,
            Self::Io(_) => IpcErrorCode::Internal,
        }
    }
}

/// Control messages handled directly by `basepass-native-host` (distinct from vault `IpcRequest`s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostControlRequest {
    /// Query native-host identity, protocol/PQ algorithm IDs, and current pairing state.
    HostInfo,

    /// Run a complete single-request X-Wing pairing ceremony via `pair_client_over_connection`.
    Pair {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_label: Option<String>,
    },

    /// Begin a two-step interactive X-Wing pairing ceremony and immediately return the 6-digit
    /// SAS [`PairingCode`] for display in the extension popup while awaiting desktop approval.
    PairStart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_label: Option<String>,
    },

    /// Await desktop approval (`PairComplete`) for an in-progress [`Self::PairStart`] ceremony
    /// and persist the resulting [`ClientCredentials`].
    PairFinish,

    /// Close any active IPC session and delete locally persisted pairing credentials.
    Unpair,
}

/// Control responses emitted by `basepass-native-host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostControlResponse {
    /// Response to [`HostControlRequest::HostInfo`].
    HostInfo {
        host_name: String,
        protocol_version: u16,
        kem_alg_id: u8,
        aead_alg_id: u8,
        paired: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_label: Option<String>,
    },

    /// Response to [`HostControlRequest::PairStart`] carrying the 6-digit SAS code (`NNN-NNN`).
    PairChallenge { code: String },

    /// Response to [`HostControlRequest::Pair`] or [`HostControlRequest::PairFinish`].
    PairComplete {
        client_id: Uuid,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },

    /// Response to [`HostControlRequest::Unpair`].
    Unpaired,
}

/// Top-level incoming native messaging request (either a host control op or a vault [`IpcRequest`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NativeHostRequest {
    Control(HostControlRequest),
    Ipc(Box<IpcRequest>),
}

/// Top-level outgoing native messaging response (either a host control reply or an [`IpcResponse`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NativeHostResponse {
    Control(HostControlResponse),
    Ipc(Box<IpcResponse>),
}

impl NativeHostResponse {
    /// Borrow the inner [`IpcResponse`] if this response came from the IPC layer.
    #[must_use]
    pub fn as_ipc(&self) -> Option<&IpcResponse> {
        match self {
            Self::Ipc(resp) => Some(resp.as_ref()),
            Self::Control(_) => None,
        }
    }

    /// Borrow the inner [`HostControlResponse`] if this response is a host control reply.
    #[must_use]
    pub fn as_control(&self) -> Option<&HostControlResponse> {
        match self {
            Self::Control(resp) => Some(resp),
            Self::Ipc(_) => None,
        }
    }
}

/// Incoming JSON envelope from a browser extension with an optional request correlation `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeRequestEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(flatten)]
    pub request: NativeHostRequest,
}

/// Outgoing JSON envelope to a browser extension echoing the caller's optional correlation `id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeResponseEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(flatten)]
    pub response: NativeHostResponse,
}

/// Resolve the canonical OS path for `native-host-pairing.json` under the user config directory.
///
/// - Linux: `$XDG_CONFIG_HOME/basepass/native-host-pairing.json` (or `~/.config/basepass/...`)
/// - macOS: `~/Library/Application Support/basepass/native-host-pairing.json`
/// - Windows: `%APPDATA%\basepass\native-host-pairing.json`
pub fn default_pairing_credentials_path() -> io::Result<PathBuf> {
    #[cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))]
    {
        let base = dirs::config_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "unable to determine user config directory for native-host-pairing.json",
                )
            })?;
        Ok(base
            .join(PAIRING_CREDENTIALS_DIR_NAME)
            .join(PAIRING_CREDENTIALS_FILENAME))
    }

    #[cfg(not(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android")))))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native host pairing credentials path is unsupported on this platform",
        ))
    }
}

/// On-disk JSON representation of `native-host-pairing.json`.
///
/// `pairing_key_b64` is held inside [`SecretString`] so its `Debug` output is redacted and
/// its memory is zeroized on drop.
#[derive(Serialize, Deserialize)]
struct StoredPairingFile {
    v: u16,
    kem_alg_id: u8,
    client_id: Uuid,
    label: String,
    #[serde(with = "crypto_secret_serde::secret_string")]
    pairing_key_b64: SecretString,
    server_ek_fingerprint_b64: String,
}

impl fmt::Debug for StoredPairingFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPairingFile")
            .field("v", &self.v)
            .field("kem_alg_id", &self.kem_alg_id)
            .field("client_id", &self.client_id)
            .field("label", &self.label)
            .field("pairing_key_b64", &REDACTED)
            .finish()
    }
}

/// Persist [`ClientCredentials`] atomically to `path` with owner-only permissions.
///
/// - On Unix: ensures parent directory is `0700` (not a symlink), writes to a sibling temp
///   file created atomically with mode `0600` (`O_CREAT | O_EXCL`), syncs to disk, and
///   atomically renames into place.
/// - On Windows: writes via a sibling temp file, restricts file permissions to the current
///   user ACL via `icacls.exe` (failing closed on ACL error, zero `unsafe`), and renames into
///   place.
pub fn save_pairing_credentials(path: &Path, creds: &ClientCredentials) -> Result<(), BridgeError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            BridgeError::Credentials("pairing credentials path must have a parent directory".into())
        })?;

    ensure_secure_credentials_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(BridgeError::Credentials(
            "pairing credentials path must not be a symlink".into(),
        ));
    }

    let stored = StoredPairingFile {
        v: PROTOCOL_VERSION,
        kem_alg_id: KEM_ALG_XWING_V1,
        client_id: creds.client_id,
        label: creds.label.clone(),
        pairing_key_b64: SecretString::from(
            STANDARD_NO_PAD.encode(creds.pairing_key.expose_bytes()),
        ),
        server_ek_fingerprint_b64: STANDARD_NO_PAD.encode(creds.server_ek_fingerprint),
    };

    let mut serialized = Zeroizing::new(serde_json::to_vec_pretty(&stored)?);
    serialized.push(b'\n');

    let nonce_id = generate_client_id()?;
    let tmp_name = format!(
        ".{PAIRING_CREDENTIALS_FILENAME}.{}.{nonce_id}.tmp",
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = write_owner_only_temp_file(&tmp_path, &serialized);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BridgeError::Io(err));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(windows)]
    apply_windows_user_only_acl(path)?;

    Ok(())
}

/// Load persisted [`ClientCredentials`] from `path`, returning `Ok(None)` if not yet paired.
///
/// Rejects symlinks, overly permissive Unix file modes (any group/world bit set), unsupported
/// protocol/KEM algorithm versions, or malformed key encodings.
pub fn load_pairing_credentials(path: &Path) -> Result<Option<ClientCredentials>, BridgeError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(BridgeError::Io(err)),
    };

    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BridgeError::Credentials(
            "pairing credentials path must be a regular file, not a symlink".into(),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(BridgeError::Credentials(format!(
                "pairing credentials file mode {mode:04o} is too permissive; expected 0600"
            )));
        }
    }

    let raw = Zeroizing::new(fs::read(path)?);
    let stored: StoredPairingFile = serde_json::from_slice(&raw)?;

    if stored.v != PROTOCOL_VERSION {
        return Err(BridgeError::Credentials(format!(
            "unsupported pairing credentials protocol version: {}",
            stored.v
        )));
    }
    if stored.kem_alg_id != KEM_ALG_XWING_V1 {
        return Err(BridgeError::Credentials(format!(
            "unsupported pairing credentials KEM algorithm: 0x{:02x}",
            stored.kem_alg_id
        )));
    }
    if stored.label.trim().is_empty() {
        return Err(BridgeError::Credentials(
            "pairing credentials label must not be empty".into(),
        ));
    }

    let decoded_key = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(stored.pairing_key_b64.expose_secret().as_bytes())
            .map_err(|_| BridgeError::Credentials("invalid base64 pairing key".into()))?,
    );
    if decoded_key.len() != 32 {
        return Err(BridgeError::Credentials(
            "pairing key must decode to exactly 32 bytes".into(),
        ));
    }
    let mut key_arr = Zeroizing::new([0u8; 32]);
    key_arr.copy_from_slice(&decoded_key);
    let pairing_key = PairingKey::from_bytes(*key_arr);

    let decoded_fp = STANDARD_NO_PAD
        .decode(stored.server_ek_fingerprint_b64.as_bytes())
        .map_err(|_| BridgeError::Credentials("invalid base64 server fingerprint".into()))?;
    let server_ek_fingerprint: [u8; 32] = decoded_fp.try_into().map_err(|_| {
        BridgeError::Credentials("server fingerprint must decode to exactly 32 bytes".into())
    })?;

    Ok(Some(ClientCredentials {
        client_id: stored.client_id,
        label: stored.label,
        pairing_key,
        server_ek_fingerprint,
    }))
}

/// Remove persisted pairing credentials at `path`, ignoring `NotFound`.
pub fn delete_pairing_credentials(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn ensure_secure_credentials_dir(dir: &Path) -> Result<(), BridgeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        }

        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BridgeError::Credentials(
                "pairing credentials parent directory must be a real directory, not a symlink"
                    .into(),
            ));
        }

        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BridgeError::Credentials(
                "pairing credentials parent directory must be a real directory, not a symlink"
                    .into(),
            ));
        }
        Ok(())
    }
}

fn write_owner_only_temp_file(tmp_path: &Path, content: &[u8]) -> Result<(), BridgeError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(tmp_path)?;
    file.write_all(content)?;
    file.sync_all()?;

    #[cfg(windows)]
    apply_windows_user_only_acl(tmp_path)?;

    Ok(())
}

/// Format a Windows `icacls.exe` principal from `USERDOMAIN` and `USERNAME`.
///
/// Produces `"{domain}\\{username}"` when `domain` is non-empty after trimming, `"{username}"`
/// when `domain` is absent or blank, and `None` when `username` is absent or blank.
#[must_use]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_windows_acl_principal(
    domain: Option<&str>,
    username: Option<&str>,
) -> Option<String> {
    let user = username.map(str::trim).filter(|u| !u.is_empty())?;
    match domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(dom) => Some(format!("{dom}\\{user}")),
        None => Some(user.to_owned()),
    }
}

#[cfg(windows)]
fn apply_windows_user_only_acl(path: &Path) -> io::Result<()> {
    // Restrict ACL to the current user without requiring `unsafe` Win32 calls.
    let domain = std::env::var("USERDOMAIN").ok();
    let username = std::env::var("USERNAME").ok();
    let principal = format_windows_acl_principal(domain.as_deref(), username.as_deref())
        .ok_or_else(|| {
            io::Error::other(
                "unable to determine current Windows user (USERNAME) for pairing credentials ACL",
            )
        })?;
    let grant = format!("{principal}:(F)");
    let output = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "icacls.exe failed to restrict pairing credentials ACL on '{}' for '{principal}' (status: {}): {}",
            path.display(),
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

/// Configuration for [`NativeHostBridge`].
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Local IPC endpoint where `basepass-app` is listening.
    pub endpoint: IpcEndpoint,
    /// Filesystem path where `native-host-pairing.json` is stored (`0600` on Unix).
    pub credentials_path: PathBuf,
    /// Fallback client label when an extension omits `client_label` during pairing.
    pub default_client_label: String,
}

impl BridgeConfig {
    /// Create a bridge configuration with explicit endpoint and credentials path (ideal for tests).
    #[must_use]
    pub fn new(endpoint: IpcEndpoint, credentials_path: PathBuf) -> Self {
        Self {
            endpoint,
            credentials_path,
            default_client_label: DEFAULT_CLIENT_LABEL.to_owned(),
        }
    }

    /// Resolve the default OS-specific IPC endpoint and pairing credentials path.
    pub fn default_for_current_os() -> Result<Self, BridgeError> {
        let endpoint = default_ipc_endpoint()?;
        let credentials_path = default_pairing_credentials_path()?;
        Ok(Self::new(endpoint, credentials_path))
    }
}

struct PendingPairSession {
    conn: IpcConnection,
    pairing: ClientPairing,
    code: PairingCode,
}

/// Stateful bridge connecting one browser extension native-messaging stream to `basepass-app`.
///
/// Automatically zeroizes ephemeral X-Wing pairing and XChaCha20-Poly1305 session keys when
/// [`Self::close`] is called or when the bridge is dropped.
pub struct NativeHostBridge {
    config: BridgeConfig,
    credentials: Option<ClientCredentials>,
    channel: Option<AuthenticatedClientChannel>,
    pending_pair: Option<PendingPairSession>,
    next_request_id: u64,
}

impl fmt::Debug for NativeHostBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeHostBridge")
            .field("endpoint", &self.config.endpoint)
            .field("credentials_path", &self.config.credentials_path)
            .field("paired", &self.credentials.is_some())
            .field("client_id", &self.credentials.as_ref().map(|c| c.client_id))
            .field("connected", &self.channel.is_some())
            .field("pairing_in_progress", &self.pending_pair.is_some())
            .finish()
    }
}

impl Drop for NativeHostBridge {
    fn drop(&mut self) {
        self.close();
    }
}

impl NativeHostBridge {
    /// Construct a new [`NativeHostBridge`], loading persisted pairing credentials if present.
    pub fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        let credentials = load_pairing_credentials(&config.credentials_path)?;
        Ok(Self {
            config,
            credentials,
            channel: None,
            pending_pair: None,
            next_request_id: 1,
        })
    }

    /// Returns `true` if this native host currently holds persisted pairing credentials.
    #[must_use]
    pub const fn is_paired(&self) -> bool {
        self.credentials.is_some()
    }

    /// Return the paired client UUID, if paired.
    #[must_use]
    pub fn client_id(&self) -> Option<Uuid> {
        self.credentials.as_ref().map(|c| c.client_id)
    }

    /// Return the pending 6-digit SAS code if a two-step pairing ceremony is in progress.
    #[must_use]
    pub fn pending_pairing_code(&self) -> Option<PairingCode> {
        self.pending_pair.as_ref().map(|p| p.code)
    }

    /// Borrow the active [`BridgeConfig`].
    #[must_use]
    pub const fn config(&self) -> &BridgeConfig {
        &self.config
    }

    /// Immediately close and zeroize any active IPC session or pending X-Wing pairing state.
    pub fn close(&mut self) {
        self.pending_pair = None;
        if let Some(ch) = self.channel.take() {
            ch.close();
        }
    }

    /// Complete a full X-Wing pairing ceremony with `basepass-app` over [`IpcConnection`]
    /// using [`pair_client_over_connection`], persisting credentials to disk (`0600` on Unix).
    ///
    /// `on_code` is invoked with the derived 6-digit SAS [`PairingCode`] as soon as
    /// `PairChallenge` is verified, while awaiting user confirmation on the desktop app.
    pub async fn pair<F>(
        &mut self,
        client_label: impl Into<String>,
        on_code: F,
    ) -> Result<(ClientCredentials, PairingCode), BridgeError>
    where
        F: FnOnce(PairingCode),
    {
        self.close();
        let label =
            resolve_client_label(Some(client_label.into()), &self.config.default_client_label);

        let mut conn = IpcConnection::connect(&self.config.endpoint).await?;
        let mut observed_code: Option<PairingCode> = None;
        let creds = pair_client_over_connection(&mut conn, label, |code| {
            observed_code = Some(code);
            on_code(code);
        })
        .await?;

        let code = observed_code.ok_or(BridgeError::Protocol(IpcError::PairingFailed))?;
        save_pairing_credentials(&self.config.credentials_path, &creds)?;
        self.credentials = Some(creds.clone());
        Ok((creds, code))
    }

    /// Start step 1 of an interactive X-Wing pairing ceremony, returning the 6-digit SAS
    /// [`PairingCode`] to show in the browser extension while awaiting desktop approval.
    pub async fn pair_start(
        &mut self,
        client_label: impl Into<String>,
    ) -> Result<PairingCode, BridgeError> {
        self.close();
        let label =
            resolve_client_label(Some(client_label.into()), &self.config.default_client_label);

        let mut conn = IpcConnection::connect(&self.config.endpoint).await?;
        let (mut pairing, start_frame) = ClientPairing::start(label)?;
        conn.send_wire(&start_frame).await?;

        let challenge = conn.recv_wire().await?;
        let (code, confirm_frame) = pairing.handle_challenge(&challenge)?;
        if let Err(send_err) = conn.send_wire(&confirm_frame).await {
            if let Ok(complete) = conn.recv_wire().await {
                let _ = pairing.handle_complete(&complete)?;
            }
            return Err(BridgeError::Transport(send_err));
        }

        self.pending_pair = Some(PendingPairSession {
            conn,
            pairing,
            code,
        });
        Ok(code)
    }

    /// Finish step 2 of an interactive X-Wing pairing ceremony after the desktop user confirms
    /// the displayed 6-digit code, persisting credentials to disk (`0600` on Unix).
    pub async fn pair_finish(&mut self) -> Result<ClientCredentials, BridgeError> {
        let mut pending =
            self.pending_pair
                .take()
                .ok_or(BridgeError::Protocol(IpcError::UnexpectedMessage(
                    "no pairing ceremony in progress",
                )))?;

        let complete = pending.conn.recv_wire().await?;
        let creds = pending.pairing.handle_complete(&complete)?;
        save_pairing_credentials(&self.config.credentials_path, &creds)?;
        self.credentials = Some(creds.clone());
        Ok(creds)
    }

    /// Close any open session and delete locally persisted pairing credentials.
    pub fn unpair(&mut self) -> Result<(), BridgeError> {
        self.close();
        self.credentials = None;
        delete_pairing_credentials(&self.config.credentials_path)?;
        Ok(())
    }

    /// Forward one vault [`IpcRequest`] to `basepass-app` over an authenticated X-Wing session.
    ///
    /// - If this native host is not paired, immediately returns
    ///   `IpcResponse::Error { code: IpcErrorCode::PairingRequired, .. }`.
    /// - If `basepass-app` rejects the stored credentials (e.g. unpaired or revoked), returns
    ///   `IpcResponse::Error { code: IpcErrorCode::NotPaired, .. }`.
    /// - Transparently reconnects once if a previously open local socket was closed while idle.
    pub async fn send_ipc_request(&mut self, req: &IpcRequest) -> IpcResponse {
        let Some(creds) = self.credentials.clone() else {
            return IpcResponse::Error {
                code: IpcErrorCode::PairingRequired,
                message: "browser extension is not paired with BasePass desktop".into(),
            };
        };

        let req_id = self.allocate_request_id();

        // Try reusing an existing authenticated session first.
        if let Some(mut ch) = self.channel.take() {
            match ch.request(req_id, req).await {
                Ok(resp_env) if resp_env.id == req_id => {
                    self.channel = Some(ch);
                    return resp_env.payload;
                }
                Ok(_) => {
                    ch.close();
                    return IpcResponse::Error {
                        code: IpcErrorCode::InvalidFrame,
                        message: "mismatched IPC response correlation id".into(),
                    };
                }
                Err(IpcTransportError::Disconnected | IpcTransportError::Io(_)) => {
                    // Server may have restarted or closed an idle connection; reconnect once below.
                    ch.close();
                }
                Err(err) => {
                    ch.close();
                    return map_transport_error_to_ipc_response(&err);
                }
            }
        }

        // Establish a fresh forward-secret X-Wing session and dispatch the request.
        let mut ch = match AuthenticatedClientChannel::connect(&self.config.endpoint, &creds).await
        {
            Ok(ch) => ch,
            Err(err) => return map_transport_error_to_ipc_response(&err),
        };

        match ch.request(req_id, req).await {
            Ok(resp_env) if resp_env.id == req_id => {
                self.channel = Some(ch);
                resp_env.payload
            }
            Ok(_) => {
                ch.close();
                IpcResponse::Error {
                    code: IpcErrorCode::InvalidFrame,
                    message: "mismatched IPC response correlation id".into(),
                }
            }
            Err(err) => {
                ch.close();
                map_transport_error_to_ipc_response(&err)
            }
        }
    }

    /// Dispatch a parsed [`NativeRequestEnvelope`] and produce its correlated response envelope.
    pub async fn handle_envelope(
        &mut self,
        envelope: NativeRequestEnvelope,
    ) -> NativeResponseEnvelope {
        let response = match envelope.request {
            NativeHostRequest::Control(HostControlRequest::HostInfo) => {
                NativeHostResponse::Control(HostControlResponse::HostInfo {
                    host_name: NATIVE_HOST_NAME.to_owned(),
                    protocol_version: PROTOCOL_VERSION,
                    kem_alg_id: KEM_ALG_XWING_V1,
                    aead_alg_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
                    paired: self.credentials.is_some(),
                    client_id: self.credentials.as_ref().map(|c| c.client_id),
                    client_label: self.credentials.as_ref().map(|c| c.label.clone()),
                })
            }
            NativeHostRequest::Control(HostControlRequest::Pair { client_label }) => {
                let label = resolve_client_label(client_label, &self.config.default_client_label);
                match self.pair(label, |_| {}).await {
                    Ok((creds, code)) => {
                        NativeHostResponse::Control(HostControlResponse::PairComplete {
                            client_id: creds.client_id,
                            label: creds.label,
                            code: Some(code.formatted()),
                        })
                    }
                    Err(err) => NativeHostResponse::Ipc(Box::new(IpcResponse::Error {
                        code: err.to_error_code(),
                        message: err.to_string(),
                    })),
                }
            }
            NativeHostRequest::Control(HostControlRequest::PairStart { client_label }) => {
                let label = resolve_client_label(client_label, &self.config.default_client_label);
                match self.pair_start(label).await {
                    Ok(code) => NativeHostResponse::Control(HostControlResponse::PairChallenge {
                        code: code.formatted(),
                    }),
                    Err(err) => NativeHostResponse::Ipc(Box::new(IpcResponse::Error {
                        code: err.to_error_code(),
                        message: err.to_string(),
                    })),
                }
            }
            NativeHostRequest::Control(HostControlRequest::PairFinish) => {
                match self.pair_finish().await {
                    Ok(creds) => NativeHostResponse::Control(HostControlResponse::PairComplete {
                        client_id: creds.client_id,
                        label: creds.label,
                        code: None,
                    }),
                    Err(err) => NativeHostResponse::Ipc(Box::new(IpcResponse::Error {
                        code: err.to_error_code(),
                        message: err.to_string(),
                    })),
                }
            }
            NativeHostRequest::Control(HostControlRequest::Unpair) => match self.unpair() {
                Ok(()) => NativeHostResponse::Control(HostControlResponse::Unpaired),
                Err(err) => NativeHostResponse::Ipc(Box::new(IpcResponse::Error {
                    code: err.to_error_code(),
                    message: err.to_string(),
                })),
            },
            NativeHostRequest::Ipc(ipc_req) => {
                NativeHostResponse::Ipc(Box::new(self.send_ipc_request(&ipc_req).await))
            }
        };

        NativeResponseEnvelope {
            id: envelope.id,
            response,
        }
    }

    /// Decode one raw JSON frame payload, dispatch it, and return the zeroizing response JSON.
    ///
    /// Invalid or oversized frames yield a structured `IpcResponse::Error` JSON payload without
    /// panicking or leaking secret values.
    pub async fn handle_raw_frame(&mut self, frame_bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        if frame_bytes.is_empty() {
            return encode_error_envelope(
                None,
                IpcErrorCode::InvalidFrame,
                "native messaging frame payload is empty",
            );
        }
        if frame_bytes.len() > MAX_NATIVE_FRAME_BYTES {
            return encode_error_envelope(
                None,
                IpcErrorCode::FrameTooLarge,
                "native messaging frame exceeds 1 MiB limit",
            );
        }

        let envelope: NativeRequestEnvelope = match serde_json::from_slice(frame_bytes) {
            Ok(env) => env,
            Err(_) => {
                return encode_error_envelope(
                    None,
                    IpcErrorCode::InvalidFrame,
                    "invalid native messaging JSON request",
                );
            }
        };

        let request_id = envelope.id;
        let response_env = self.handle_envelope(envelope).await;

        match serde_json::to_vec(&response_env) {
            Ok(bytes) if bytes.len() <= MAX_NATIVE_FRAME_BYTES => Zeroizing::new(bytes),
            Ok(mut oversized) => {
                zeroize::Zeroize::zeroize(&mut oversized);
                encode_error_envelope(
                    request_id,
                    IpcErrorCode::FrameTooLarge,
                    "native messaging response exceeds 1 MiB limit",
                )
            }
            Err(_) => encode_error_envelope(
                request_id,
                IpcErrorCode::Internal,
                "failed to serialize native messaging response",
            ),
        }
    }

    /// Drive the native messaging framing loop over `reader` / `writer` until clean EOF.
    ///
    /// Closes and zeroizes the underlying IPC session cleanly on EOF or I/O error.
    pub async fn serve_io<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<()> {
        loop {
            let Some(frame) = read_native_frame(reader)? else {
                self.close();
                return Ok(());
            };
            let frame = Zeroizing::new(frame);
            let reply = self.handle_raw_frame(&frame).await;
            write_native_frame(writer, &reply)?;
        }
    }

    fn allocate_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        id
    }
}

fn resolve_client_label(requested: Option<String>, fallback: &str) -> String {
    match requested {
        Some(label) if !label.trim().is_empty() => label,
        _ => fallback.to_owned(),
    }
}

fn transport_error_code(err: &IpcTransportError) -> IpcErrorCode {
    match err {
        IpcTransportError::Protocol(ipc_err) => ipc_err.error_code(),
        IpcTransportError::PeerCredentialMismatch { .. } => IpcErrorCode::PeerCredentialMismatch,
        IpcTransportError::Io(_)
        | IpcTransportError::InvalidEndpoint(_)
        | IpcTransportError::InsecureEndpoint(_)
        | IpcTransportError::SecuritySetup(_)
        | IpcTransportError::PeerCredentialLookup(_)
        | IpcTransportError::Disconnected
        | IpcTransportError::UnsupportedPlatform => IpcErrorCode::Internal,
    }
}

fn map_transport_error_to_ipc_response(err: &IpcTransportError) -> IpcResponse {
    match err {
        IpcTransportError::Protocol(IpcError::RemoteError { code, message }) => {
            IpcResponse::Error {
                code: *code,
                message: message.clone(),
            }
        }
        IpcTransportError::Protocol(ipc_err) => IpcResponse::Error {
            code: ipc_err.error_code(),
            message: ipc_err.to_string(),
        },
        IpcTransportError::PeerCredentialMismatch { detail } => IpcResponse::Error {
            code: IpcErrorCode::PeerCredentialMismatch,
            message: detail.clone(),
        },
        IpcTransportError::Disconnected => IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "BasePass desktop disconnected".into(),
        },
        IpcTransportError::Io(_) => IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "unable to connect to BasePass desktop app".into(),
        },
        other => IpcResponse::Error {
            code: transport_error_code(other),
            message: other.to_string(),
        },
    }
}

fn encode_error_envelope(
    id: Option<u64>,
    code: IpcErrorCode,
    message: impl Into<String>,
) -> Zeroizing<Vec<u8>> {
    let env = NativeResponseEnvelope {
        id,
        response: NativeHostResponse::Ipc(Box::new(IpcResponse::Error {
            code,
            message: message.into(),
        })),
    };
    let bytes = serde_json::to_vec(&env).unwrap_or_else(|_| {
        br#"{"op":"error","code":"internal","message":"serialization failed"}"#.to_vec()
    });
    Zeroizing::new(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_credentials_roundtrip_and_strict_unix_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("basepass")
            .join(PAIRING_CREDENTIALS_FILENAME);

        assert!(load_pairing_credentials(&path).unwrap().is_none());

        let creds = ClientCredentials {
            client_id: generate_client_id().unwrap(),
            label: "Firefox Extension".into(),
            pairing_key: PairingKey::generate().unwrap(),
            server_ek_fingerprint: [0x42u8; 32],
        };
        save_pairing_credentials(&path, &creds).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }

        let loaded = load_pairing_credentials(&path).unwrap().unwrap();
        assert_eq!(loaded.client_id, creds.client_id);
        assert_eq!(loaded.label, creds.label);
        assert_eq!(loaded.server_ek_fingerprint, creds.server_ek_fingerprint);
        assert_eq!(
            loaded.pairing_key.expose_bytes(),
            creds.pairing_key.expose_bytes()
        );

        delete_pairing_credentials(&path).unwrap();
        assert!(load_pairing_credentials(&path).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn load_pairing_credentials_rejects_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PAIRING_CREDENTIALS_FILENAME);
        let creds = ClientCredentials {
            client_id: generate_client_id().unwrap(),
            label: "Chrome Extension".into(),
            pairing_key: PairingKey::generate().unwrap(),
            server_ek_fingerprint: [0x11u8; 32],
        };
        save_pairing_credentials(&path, &creds).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_pairing_credentials(&path).unwrap_err();
        assert!(matches!(err, BridgeError::Credentials(_)));
    }

    #[test]
    fn debug_output_redacts_pairing_key_material() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PAIRING_CREDENTIALS_FILENAME);
        let key_bytes = [0xABu8; 32];
        let key_b64 = STANDARD_NO_PAD.encode(key_bytes);

        let stored = StoredPairingFile {
            v: PROTOCOL_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            client_id: Uuid::nil(),
            label: "Edge Extension".into(),
            pairing_key_b64: SecretString::from(key_b64.clone()),
            server_ek_fingerprint_b64: STANDARD_NO_PAD.encode([0xCDu8; 32]),
        };

        let stored_debug = format!("{stored:?}");
        assert!(stored_debug.contains(REDACTED));
        assert!(!stored_debug.contains(&key_b64));

        let creds = ClientCredentials {
            client_id: Uuid::nil(),
            label: "Edge Extension".into(),
            pairing_key: PairingKey::from_bytes(key_bytes),
            server_ek_fingerprint: [0xCDu8; 32],
        };
        save_pairing_credentials(&path, &creds).unwrap();

        let bridge = NativeHostBridge::new(BridgeConfig::new(
            IpcEndpoint::UnixPath(dir.path().join("ipc.sock")),
            path,
        ))
        .unwrap();
        let bridge_debug = format!("{bridge:?}");
        assert!(!bridge_debug.contains(&key_b64));
    }

    #[tokio::test]
    async fn unpaired_bridge_rejects_vault_requests_with_pairing_required() {
        let dir = tempfile::tempdir().unwrap();
        let mut bridge = NativeHostBridge::new(BridgeConfig::new(
            IpcEndpoint::UnixPath(dir.path().join("missing.sock")),
            dir.path().join(PAIRING_CREDENTIALS_FILENAME),
        ))
        .unwrap();

        assert!(!bridge.is_paired());

        let resp = bridge.send_ipc_request(&IpcRequest::Status).await;
        assert!(matches!(
            resp,
            IpcResponse::Error {
                code: IpcErrorCode::PairingRequired,
                ..
            }
        ));

        let raw_reply = bridge.handle_raw_frame(br#"{"id":7,"op":"ping"}"#).await;
        let parsed: NativeResponseEnvelope = serde_json::from_slice(&raw_reply).unwrap();
        assert_eq!(parsed.id, Some(7));
        assert!(matches!(
            parsed.response.as_ipc(),
            Some(IpcResponse::Error {
                code: IpcErrorCode::PairingRequired,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn host_info_reports_pq_algorithm_ids_and_pairing_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut bridge = NativeHostBridge::new(BridgeConfig::new(
            IpcEndpoint::UnixPath(dir.path().join("missing.sock")),
            dir.path().join(PAIRING_CREDENTIALS_FILENAME),
        ))
        .unwrap();

        let reply = bridge
            .handle_raw_frame(br#"{"id":1,"op":"host_info"}"#)
            .await;
        let parsed: NativeResponseEnvelope = serde_json::from_slice(&reply).unwrap();
        assert_eq!(parsed.id, Some(1));
        match parsed.response {
            NativeHostResponse::Control(HostControlResponse::HostInfo {
                host_name,
                protocol_version,
                kem_alg_id,
                aead_alg_id,
                paired,
                client_id,
                client_label,
            }) => {
                assert_eq!(host_name, NATIVE_HOST_NAME);
                assert_eq!(protocol_version, PROTOCOL_VERSION);
                assert_eq!(kem_alg_id, KEM_ALG_XWING_V1);
                assert_eq!(aead_alg_id, AEAD_ALG_XCHACHA20_POLY1305_V1);
                assert!(!paired);
                assert!(client_id.is_none());
                assert!(client_label.is_none());
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn malformed_json_and_empty_frames_return_invalid_frame_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut bridge = NativeHostBridge::new(BridgeConfig::new(
            IpcEndpoint::UnixPath(dir.path().join("missing.sock")),
            dir.path().join(PAIRING_CREDENTIALS_FILENAME),
        ))
        .unwrap();

        let empty_reply = bridge.handle_raw_frame(b"").await;
        let parsed_empty: NativeResponseEnvelope = serde_json::from_slice(&empty_reply).unwrap();
        assert!(matches!(
            parsed_empty.response.as_ipc(),
            Some(IpcResponse::Error {
                code: IpcErrorCode::InvalidFrame,
                ..
            })
        ));

        let bad_reply = bridge.handle_raw_frame(b"{not valid json").await;
        let parsed_bad: NativeResponseEnvelope = serde_json::from_slice(&bad_reply).unwrap();
        assert!(matches!(
            parsed_bad.response.as_ipc(),
            Some(IpcResponse::Error {
                code: IpcErrorCode::InvalidFrame,
                ..
            })
        ));
    }

    #[test]
    fn format_windows_acl_principal_handles_domain_whitespace_and_missing_user() {
        assert_eq!(
            format_windows_acl_principal(Some("CORP"), Some("alice")),
            Some("CORP\\alice".to_owned())
        );
        assert_eq!(
            format_windows_acl_principal(Some("  WORKGROUP  "), Some("  bob  ")),
            Some("WORKGROUP\\bob".to_owned())
        );
        assert_eq!(
            format_windows_acl_principal(None, Some("alice")),
            Some("alice".to_owned())
        );
        assert_eq!(
            format_windows_acl_principal(Some("   "), Some("alice")),
            Some("alice".to_owned())
        );
        assert_eq!(format_windows_acl_principal(Some("CORP"), None), None);
        assert_eq!(
            format_windows_acl_principal(Some("CORP"), Some("   ")),
            None
        );
        assert_eq!(format_windows_acl_principal(None, Some("")), None);
    }
}
