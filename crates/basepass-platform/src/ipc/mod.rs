// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated local IPC transport built on `interprocess` 2.4.11 and `basepass-ipc`.
//!
//! Combines:
//! 1. OS-restricted local socket / named pipe endpoints (`0600` Unix domain sockets inside
//!    `0700` directories on Linux/macOS; user-SID protected-DACL named pipes on Windows),
//! 2. OS peer credential verification (`SO_PEERCRED`, `LOCAL_PEERCRED` + `LOCAL_PEERPID`,
//!    or `GetNamedPipeClientProcessId` + `TokenUser` `EqualSid`) **before** any wire byte
//!    is processed, and
//! 3. Post-quantum X-Wing mutual authentication and XChaCha20-Poly1305 session encryption
//!    from `basepass-ipc` with automatic key zeroization on disconnect.

pub mod credentials;
pub mod peer;
mod security;
pub mod server_store;

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use basepass_ipc::{
    ClientCredentials, ClientHandshake, ClientPairing, DEFAULT_PAIRING_TTL_SECS, IpcError,
    IpcErrorCode, IpcRequest, IpcResponse, LENGTH_PREFIX_BYTES, PairedClientRecord,
    PairedClientStore, PairingCode, PendingPairingPrompt, RpcRequestEnvelope, RpcResponseEnvelope,
    ServerHandshake, ServerPairing, Session, WireFrame, XWingKeypair, decode_payload, encode_frame,
    parse_length_prefix,
};
use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::{GenericFilePath, GenericNamespaced, ListenerOptions, Name};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

pub use credentials::{
    CLI_PAIRING_FILENAME, MCP_PAIRING_FILENAME, NATIVE_HOST_PAIRING_FILENAME,
    PAIRING_CREDENTIALS_DIR_NAME, PairedCredentialFile, SSH_AGENT_PAIRING_FILENAME,
    default_client_credentials_path, format_windows_acl_principal,
};
pub use peer::{PeerIdentity, PeerPolicy, verify_peer_credentials};
pub use server_store::{
    DEFAULT_IPC_SERVER_STORE_FILENAME, DESKTOP_IPC_STORE_AAD, DESKTOP_IPC_STORE_KEYSTORE_SERVICE,
    DESKTOP_IPC_STORE_KEYSTORE_SLOT, PairedClientSummary, PersistentIpcServerStore,
};

/// macOS App Group container identifier shared with BasePass app extensions.
pub use crate::keychain::MACOS_APP_GROUP_ID;

/// Default Unix socket filename inside the BasePass runtime / App Group directory.
pub const DEFAULT_SOCKET_FILENAME: &str = "ipc.sock";

/// Maximum safe Unix `sun_path` length on macOS (`sizeof(sockaddr_un.sun_path) == 104`).
#[cfg(target_os = "macos")]
const MAX_MACOS_SOCKET_PATH_BYTES: usize = 100;

/// Errors returned by local IPC transport setup, peer authentication, or framing I/O.
#[derive(Debug, Error)]
pub enum IpcTransportError {
    /// Underlying OS socket / named pipe I/O error.
    #[error("IPC transport I/O error: {0}")]
    Io(#[from] io::Error),

    /// Protocol, framing, pairing, handshake, or AEAD error from `basepass-ipc`.
    #[error("IPC protocol error: {0}")]
    Protocol(#[from] IpcError),

    /// Endpoint path or name is invalid on this operating system.
    #[error("invalid IPC endpoint: {0}")]
    InvalidEndpoint(String),

    /// Socket directory or path failed ownership/symlink/permission checks.
    #[error("insecure IPC endpoint: {0}")]
    InsecureEndpoint(&'static str),

    /// Failed to configure OS-level security controls (e.g., Windows DACL).
    #[error("IPC security setup failed: {0}")]
    SecuritySetup(String),

    /// OS peer credential lookup failed.
    #[error("failed to query peer credentials: {0}")]
    PeerCredentialLookup(io::Error),

    /// Connected peer's OS user identity did not satisfy the active [`PeerPolicy`].
    #[error("peer OS credential mismatch: {detail}")]
    PeerCredentialMismatch { detail: String },

    /// Remote peer closed the connection cleanly before completing a frame.
    #[error("IPC peer disconnected")]
    Disconnected,

    /// Current operating system does not support local IPC transport.
    #[error("local IPC transport is unsupported on this platform")]
    UnsupportedPlatform,

    /// Persisted IPC credentials or encrypted server store is malformed, tampered, or insecure.
    #[error("invalid IPC credentials store: {0}")]
    Credentials(String),
}

/// Platform-appropriate local IPC endpoint address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcEndpoint {
    /// Filesystem-backed Unix domain socket path (Linux, macOS, BSD).
    UnixPath(PathBuf),
    /// Namespaced local socket name (Windows `\\.\pipe\<name>`).
    NamedPipe(String),
}

impl IpcEndpoint {
    /// Convert this endpoint into an `interprocess` [`Name`].
    pub fn to_local_socket_name(&self) -> Result<Name<'_>, IpcTransportError> {
        match self {
            Self::UnixPath(path) => path
                .as_os_str()
                .to_fs_name::<GenericFilePath>()
                .map_err(|err| IpcTransportError::InvalidEndpoint(err.to_string())),
            Self::NamedPipe(name) => name
                .as_str()
                .to_ns_name::<GenericNamespaced>()
                .map_err(|err| IpcTransportError::InvalidEndpoint(err.to_string())),
        }
    }
}

/// Resolve the default OS-specific BasePass local IPC endpoint.
///
/// - **Linux:** `$XDG_RUNTIME_DIR/basepass/ipc.sock`, falling back to
///   `$XDG_STATE_HOME/basepass/ipc.sock` or `$HOME/.local/state/basepass/ipc.sock`.
/// - **macOS:** `~/Library/Group Containers/group.io.basepass.vault/ipc.sock` if the
///   App Group container directory exists (signed app builds), otherwise
///   `~/Library/Application Support/BasePass/ipc.sock` (unsigned dev builds), with a
///   fallback under `$TMPDIR/basepass-<uid>/ipc.sock` if a long home path would exceed
///   macOS's 104-byte `sun_path` limit.
/// - **Windows:** Namespaced pipe `basepass-ipc-<CURRENT_USER_SID>` (i.e.
///   `\\.\pipe\basepass-ipc-<CURRENT_USER_SID>`).
pub fn default_ipc_endpoint() -> Result<IpcEndpoint, IpcTransportError> {
    #[cfg(target_os = "linux")]
    {
        let base_dir = dirs::runtime_dir()
            .or_else(dirs::state_dir)
            .or_else(dirs::data_local_dir)
            .ok_or_else(|| {
                IpcTransportError::InvalidEndpoint(
                    "unable to resolve XDG_RUNTIME_DIR or user state directory".into(),
                )
            })?;
        Ok(IpcEndpoint::UnixPath(
            base_dir.join("basepass").join(DEFAULT_SOCKET_FILENAME),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().ok_or_else(|| {
            IpcTransportError::InvalidEndpoint("unable to resolve macOS home directory".into())
        })?;
        let app_group_dir = home
            .join("Library")
            .join("Group Containers")
            .join(MACOS_APP_GROUP_ID);
        let candidate = if app_group_dir.is_dir() {
            app_group_dir.join(DEFAULT_SOCKET_FILENAME)
        } else {
            let support_dir = dirs::data_local_dir()
                .unwrap_or_else(|| home.join("Library").join("Application Support"));
            support_dir.join("BasePass").join(DEFAULT_SOCKET_FILENAME)
        };

        if candidate.as_os_str().len() <= MAX_MACOS_SOCKET_PATH_BYTES {
            Ok(IpcEndpoint::UnixPath(candidate))
        } else {
            let uid = nix::unistd::geteuid().as_raw();
            Ok(IpcEndpoint::UnixPath(
                std::env::temp_dir()
                    .join(format!("basepass-{uid}"))
                    .join(DEFAULT_SOCKET_FILENAME),
            ))
        }
    }

    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        // Mobile sandboxes do not expose a generic desktop runtime socket path.
        // iOS uses App Group container paths injected from Swift; Android uses Binder /
        // Credential Manager IPC or explicit app-private paths via `basepass-ffi`.
        Err(IpcTransportError::UnsupportedPlatform)
    }

    #[cfg(all(
        unix,
        not(target_os = "linux"),
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ))]
    {
        let base_dir = dirs::runtime_dir()
            .or_else(dirs::state_dir)
            .or_else(dirs::home_dir)
            .ok_or_else(|| {
                IpcTransportError::InvalidEndpoint(
                    "unable to resolve Unix runtime directory".into(),
                )
            })?;
        Ok(IpcEndpoint::UnixPath(
            base_dir.join("basepass").join(DEFAULT_SOCKET_FILENAME),
        ))
    }

    #[cfg(windows)]
    {
        let sid = security::current_process_user_sid_string()?;
        Ok(IpcEndpoint::NamedPipe(format!("basepass-ipc-{sid}")))
    }

    #[cfg(not(any(unix, windows)))]
    {
        Err(IpcTransportError::UnsupportedPlatform)
    }
}

/// Async local IPC listener enforcing OS endpoint permissions and peer credential checks.
#[derive(Debug)]
pub struct IpcListener {
    listener: LocalSocketListener,
    endpoint: IpcEndpoint,
    policy: PeerPolicy,
}

impl IpcListener {
    /// Bind a new local IPC listener at `endpoint` enforcing [`PeerPolicy::SameCurrentUser`].
    pub fn bind(endpoint: &IpcEndpoint) -> Result<Self, IpcTransportError> {
        Self::bind_with_policy(endpoint, PeerPolicy::SameCurrentUser)
    }

    /// Bind a new local IPC listener at `endpoint` enforcing a custom [`PeerPolicy`].
    pub fn bind_with_policy(
        endpoint: &IpcEndpoint,
        policy: PeerPolicy,
    ) -> Result<Self, IpcTransportError> {
        #[cfg(unix)]
        if let IpcEndpoint::UnixPath(path) = endpoint {
            security::ensure_secure_socket_dir(path)?;
        }

        let name = endpoint.to_local_socket_name()?;
        let opts = ListenerOptions::new()
            .name(name)
            .reclaim_name(true)
            .try_overwrite(true)
            .max_spin_time(Duration::from_millis(250));

        // On Linux (and FreeBSD 14.3+/OpenBSD), `interprocess` supports atomic pre-bind
        // `fchmod(0o600)` via `ListenerOptionsExt::mode`. On macOS that option returns
        // `ErrorKind::Unsupported`, so macOS relies on the `0o700` parent dir + post-bind `0o600`.
        #[cfg(target_os = "linux")]
        let opts = {
            use interprocess::os::unix::local_socket::ListenerOptionsExt;
            opts.mode(0o600)
        };

        #[cfg(windows)]
        let opts = {
            use interprocess::os::windows::local_socket::ListenerOptionsExt;
            let sd = security::current_user_only_security_descriptor()?;
            opts.security_descriptor(sd)
        };

        let listener = opts.create_tokio()?;

        #[cfg(unix)]
        if let IpcEndpoint::UnixPath(path) = endpoint {
            security::tighten_socket_permissions(path)?;
        }

        Ok(Self {
            listener,
            endpoint: endpoint.clone(),
            policy,
        })
    }

    /// Borrow the bound [`IpcEndpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Accept the next incoming connection and immediately verify its OS peer credentials.
    ///
    /// Connections whose OS UID / Windows SID fails [`PeerPolicy`] are dropped before any
    /// IPC bytes are read.
    pub async fn accept(&self) -> Result<IpcConnection, IpcTransportError> {
        let stream = self.listener.accept().await?;
        let peer = verify_peer_credentials(&stream, &self.policy)?;
        Ok(IpcConnection { stream, peer })
    }
}

/// A local IPC stream whose OS peer credentials have been verified.
#[derive(Debug)]
pub struct IpcConnection {
    stream: LocalSocketStream,
    peer: PeerIdentity,
}

impl IpcConnection {
    /// Connect to `endpoint` and verify the server's OS peer credentials under
    /// [`PeerPolicy::SameCurrentUser`].
    pub async fn connect(endpoint: &IpcEndpoint) -> Result<Self, IpcTransportError> {
        Self::connect_with_policy(endpoint, &PeerPolicy::SameCurrentUser).await
    }

    /// Connect to `endpoint` and verify the server's OS peer credentials under `policy`.
    pub async fn connect_with_policy(
        endpoint: &IpcEndpoint,
        policy: &PeerPolicy,
    ) -> Result<Self, IpcTransportError> {
        let name = endpoint.to_local_socket_name()?;
        let stream = LocalSocketStream::connect(name).await?;
        let peer = verify_peer_credentials(&stream, policy)?;
        Ok(Self { stream, peer })
    }

    /// Verified OS identity of the remote peer.
    #[must_use]
    pub const fn peer_identity(&self) -> &PeerIdentity {
        &self.peer
    }

    /// Encode and write one length-prefixed [`WireFrame`] to the stream.
    pub async fn send_wire(&mut self, frame: &WireFrame) -> Result<(), IpcTransportError> {
        let encoded = encode_frame(frame)?;
        self.stream.write_all(&encoded).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Read and decode one length-prefixed [`WireFrame`] from the stream.
    ///
    /// Validates the 4-byte big-endian length prefix against `MAX_FRAME_BYTES` (1 MiB)
    /// **before** allocating the payload buffer.
    pub async fn recv_wire(&mut self) -> Result<WireFrame, IpcTransportError> {
        let mut header = [0u8; LENGTH_PREFIX_BYTES];
        match self.stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(IpcTransportError::Disconnected);
            }
            Err(err) => return Err(IpcTransportError::Io(err)),
        }

        let payload_len = parse_length_prefix(header)?;
        let mut payload = vec![0u8; payload_len];
        match self.stream.read_exact(&mut payload).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(IpcTransportError::Disconnected);
            }
            Err(err) => return Err(IpcTransportError::Io(err)),
        }

        Ok(decode_payload(&payload)?)
    }
}

/// Authenticated, post-quantum encrypted server-side IPC channel.
///
/// Ephemeral session keys inside [`Session`] are automatically zeroized when this channel
/// is dropped (on disconnect) or explicitly closed via [`Self::close`].
#[derive(Debug)]
pub struct AuthenticatedServerChannel {
    conn: IpcConnection,
    session: Session,
    client_label: String,
}

impl AuthenticatedServerChannel {
    /// Drive the server side of the X-Wing authenticated handshake on `conn`.
    ///
    /// Unpaired clients (`IpcError::NotPaired`) or invalid MACs receive a structured
    /// [`WireFrame::error`] and are rejected **before** returning an authenticated channel.
    pub async fn accept(
        mut conn: IpcConnection,
        store: &impl PairedClientStore,
    ) -> Result<Self, IpcTransportError> {
        let hello = conn.recv_wire().await?;
        let (handshake, server_hello) = match ServerHandshake::accept_hello(store, &hello) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = conn
                    .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                    .await;
                return Err(IpcTransportError::Protocol(err));
            }
        };

        let client_label = handshake.client_label().to_owned();
        conn.send_wire(&server_hello).await?;

        let finish = conn.recv_wire().await?;
        let session = match handshake.finish(&finish) {
            Ok(session) => session,
            Err(err) => {
                let _ = conn
                    .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                    .await;
                return Err(IpcTransportError::Protocol(err));
            }
        };

        Ok(Self {
            conn,
            session,
            client_label,
        })
    }

    /// Authenticated client UUID.
    #[must_use]
    pub const fn client_id(&self) -> Uuid {
        self.session.client_id()
    }

    /// Human-readable label of the paired client.
    #[must_use]
    pub fn client_label(&self) -> &str {
        &self.client_label
    }

    /// Verified OS peer identity.
    #[must_use]
    pub const fn peer_identity(&self) -> &PeerIdentity {
        self.conn.peer_identity()
    }

    /// Receive and decrypt the next [`RpcRequestEnvelope`] from the paired client.
    pub async fn recv_request(&mut self) -> Result<RpcRequestEnvelope, IpcTransportError> {
        let frame = self.conn.recv_wire().await?;
        Ok(self.session.open_request(&frame)?)
    }

    /// Encrypt and send an [`IpcResponse`] correlated to `id`.
    pub async fn send_response(
        &mut self,
        id: u64,
        response: &IpcResponse,
    ) -> Result<(), IpcTransportError> {
        let frame = self.session.seal_response(id, response)?;
        self.conn.send_wire(&frame).await
    }

    /// Immediately zeroize all ephemeral session keys and close the channel.
    pub fn close(mut self) {
        self.session.close();
    }
}

/// Authenticated, post-quantum encrypted client-side IPC channel.
///
/// Ephemeral session keys inside [`Session`] are automatically zeroized on drop or [`Self::close`].
#[derive(Debug)]
pub struct AuthenticatedClientChannel {
    conn: IpcConnection,
    session: Session,
}

impl AuthenticatedClientChannel {
    /// Connect to `endpoint`, verify server OS peer credentials, and complete the X-Wing
    /// authenticated session handshake.
    pub async fn connect(
        endpoint: &IpcEndpoint,
        creds: &ClientCredentials,
    ) -> Result<Self, IpcTransportError> {
        let conn = IpcConnection::connect(endpoint).await?;
        Self::handshake(conn, creds).await
    }

    /// Complete the X-Wing authenticated session handshake over an already-connected [`IpcConnection`].
    pub async fn handshake(
        mut conn: IpcConnection,
        creds: &ClientCredentials,
    ) -> Result<Self, IpcTransportError> {
        let (handshake, client_hello) = ClientHandshake::start(creds)?;
        conn.send_wire(&client_hello).await?;

        let server_hello = conn.recv_wire().await?;
        let (session, client_finish) = handshake.finish(&server_hello)?;
        conn.send_wire(&client_finish).await?;

        Ok(Self { conn, session })
    }

    /// Verified OS peer identity of the desktop server.
    #[must_use]
    pub const fn peer_identity(&self) -> &PeerIdentity {
        self.conn.peer_identity()
    }

    /// Encrypt and send one [`IpcRequest`] and await the matching decrypted [`RpcResponseEnvelope`].
    pub async fn request(
        &mut self,
        id: u64,
        request: &IpcRequest,
    ) -> Result<RpcResponseEnvelope, IpcTransportError> {
        let frame = self.session.seal_request(id, request)?;
        self.conn.send_wire(&frame).await?;
        let resp_frame = self.conn.recv_wire().await?;
        Ok(self.session.open_response(&resp_frame)?)
    }

    /// Immediately zeroize all ephemeral session keys and close the channel.
    pub fn close(mut self) {
        self.session.close();
    }
}

/// Drive the client side of the X-Wing pairing ceremony over an [`IpcConnection`].
///
/// `on_code` is invoked with the 6-digit SAS [`PairingCode`] once the server's challenge
/// has been verified, so the CLI or browser extension can display it while awaiting desktop
/// user confirmation.
pub async fn pair_client_over_connection<F>(
    conn: &mut IpcConnection,
    client_label: impl Into<String>,
    on_code: F,
) -> Result<ClientCredentials, IpcTransportError>
where
    F: FnOnce(PairingCode),
{
    let (mut pairing, start) = ClientPairing::start(client_label)?;
    conn.send_wire(&start).await?;

    let challenge = conn.recv_wire().await?;
    let (code, confirm) = pairing.handle_challenge(&challenge)?;
    on_code(code);
    if let Err(send_err) = conn.send_wire(&confirm).await {
        // If the server rejected pairing early and closed the socket, drain its error frame
        // (e.g. `IpcErrorCode::UserDenied`) before surfacing the transport I/O error.
        if let Ok(complete) = conn.recv_wire().await {
            return Ok(pairing.handle_complete(&complete)?);
        }
        return Err(send_err);
    }

    let complete = conn.recv_wire().await?;
    Ok(pairing.handle_complete(&complete)?)
}

/// Server-side transport helper for one interactive desktop pairing ceremony.
#[derive(Debug)]
pub struct ServerPairingTransport {
    conn: IpcConnection,
    pairing: ServerPairing,
}

impl ServerPairingTransport {
    /// Read `PairStart` from `conn`, compute the X-Wing challenge and SAS code, and send
    /// `PairChallenge` back to the client.
    pub async fn begin(
        mut conn: IpcConnection,
        server_identity: &XWingKeypair,
        now_unix_secs: u64,
    ) -> Result<Self, IpcTransportError> {
        let start = conn.recv_wire().await?;
        let (pairing, challenge) = match ServerPairing::handle_start(
            server_identity,
            &start,
            now_unix_secs,
            DEFAULT_PAIRING_TTL_SECS,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = conn
                    .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                    .await;
                return Err(IpcTransportError::Protocol(err));
            }
        };
        conn.send_wire(&challenge).await?;
        Ok(Self { conn, pairing })
    }

    /// Return the prompt details (label + 6-digit SAS code + expiry) for desktop UI display.
    #[must_use]
    pub fn prompt(&self) -> PendingPairingPrompt {
        self.pairing.prompt()
    }

    /// Approve the pairing after the desktop user confirms the displayed code, read
    /// `PairConfirm`, send `PairComplete`, and return the [`PairedClientRecord`] to pin.
    pub async fn approve_and_finish(
        mut self,
        now_unix_secs: u64,
    ) -> Result<PairedClientRecord, IpcTransportError> {
        self.pairing.approve(now_unix_secs)?;
        let confirm = self.conn.recv_wire().await?;
        let (record, complete) = match self.pairing.handle_confirm(&confirm, now_unix_secs) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self
                    .conn
                    .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                    .await;
                return Err(IpcTransportError::Protocol(err));
            }
        };
        self.conn.send_wire(&complete).await?;
        Ok(record)
    }

    /// Reject the pairing (user clicked Deny), notify the client, and zeroize pairing secrets.
    pub async fn reject(mut self) -> Result<(), IpcTransportError> {
        let _ = self
            .conn
            .send_wire(&WireFrame::error(
                IpcErrorCode::UserDenied,
                "pairing rejected by user",
            ))
            .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use basepass_ipc::{
        InMemoryPairedClientStore, PROTOCOL_VERSION, PairingKey, generate_client_id,
    };

    use super::*;

    #[cfg(unix)]
    fn test_endpoint(dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
        IpcEndpoint::UnixPath(dir.path().join(name))
    }

    #[cfg(windows)]
    fn test_endpoint(_dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
        let id = generate_client_id().unwrap();
        IpcEndpoint::NamedPipe(format!("basepass-test-{name}-{id}"))
    }

    #[test]
    fn default_endpoint_resolves_for_current_os() {
        let ep = default_ipc_endpoint().unwrap();
        #[cfg(unix)]
        match ep {
            IpcEndpoint::UnixPath(path) => {
                assert!(path.ends_with(DEFAULT_SOCKET_FILENAME));
            }
            IpcEndpoint::NamedPipe(_) => panic!("expected UnixPath on Unix"),
        }
        #[cfg(windows)]
        match ep {
            IpcEndpoint::NamedPipe(name) => {
                assert!(name.starts_with("basepass-ipc-S-"));
            }
            IpcEndpoint::UnixPath(_) => panic!("expected NamedPipe on Windows"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_and_dir_have_strict_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("sockdir").join("ipc.sock");
        let ep = IpcEndpoint::UnixPath(nested.clone());

        let _listener = IpcListener::bind(&ep).unwrap();

        let dir_mode = std::fs::metadata(nested.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn full_pairing_and_authenticated_session_over_local_socket() {
        let dir = tempfile::tempdir().unwrap();
        let ep = test_endpoint(&dir, "paired.sock");
        let listener = IpcListener::bind(&ep).unwrap();
        let server_identity = XWingKeypair::generate().unwrap();
        let now = 1_770_000_000u64;

        let ep_client = ep.clone();
        let server_task = tokio::spawn(async move {
            // 1. Pairing connection.
            let conn = listener.accept().await.unwrap();
            let pairing = ServerPairingTransport::begin(conn, &server_identity, now)
                .await
                .unwrap();
            let server_code = pairing.prompt().code;
            let record = pairing.approve_and_finish(now + 1).await.unwrap();

            let mut store = InMemoryPairedClientStore::new();
            store.insert(record);

            // 2. Authenticated RPC session.
            let conn2 = listener.accept().await.unwrap();
            let mut channel = AuthenticatedServerChannel::accept(conn2, &store)
                .await
                .unwrap();
            let req = channel.recv_request().await.unwrap();
            assert_eq!(req.id, 7);
            assert!(matches!(req.payload, IpcRequest::Ping));
            channel
                .send_response(
                    7,
                    &IpcResponse::Pong {
                        protocol_version: PROTOCOL_VERSION,
                    },
                )
                .await
                .unwrap();
            channel.close();
            server_code
        });

        let mut pair_conn = IpcConnection::connect(&ep_client).await.unwrap();
        let mut client_code = None;
        let creds = pair_client_over_connection(&mut pair_conn, "bp CLI", |code| {
            client_code = Some(code);
        })
        .await
        .unwrap();
        drop(pair_conn);

        let mut client = AuthenticatedClientChannel::connect(&ep_client, &creds)
            .await
            .unwrap();
        let resp = client.request(7, &IpcRequest::Ping).await.unwrap();
        assert_eq!(resp.id, 7);
        assert!(matches!(
            resp.payload,
            IpcResponse::Pong {
                protocol_version: 1
            }
        ));
        client.close();

        let server_code = server_task.await.unwrap();
        assert_eq!(client_code, Some(server_code));
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn unpaired_client_rejected_before_any_vault_command() {
        let dir = tempfile::tempdir().unwrap();
        let ep = test_endpoint(&dir, "unpaired.sock");
        let listener = IpcListener::bind(&ep).unwrap();

        let server_task = tokio::spawn(async move {
            let store = InMemoryPairedClientStore::new();
            let conn = listener.accept().await.unwrap();
            AuthenticatedServerChannel::accept(conn, &store).await
        });

        let bogus = ClientCredentials {
            client_id: generate_client_id().unwrap(),
            label: "unpaired".into(),
            pairing_key: PairingKey::generate().unwrap(),
            server_ek_fingerprint: [0u8; 32],
        };

        let client_res = AuthenticatedClientChannel::connect(&ep, &bogus).await;
        assert!(matches!(
            client_res,
            Err(IpcTransportError::Protocol(IpcError::RemoteError {
                code: IpcErrorCode::NotPaired,
                ..
            }))
        ));

        let server_res = server_task.await.unwrap();
        assert!(matches!(
            server_res,
            Err(IpcTransportError::Protocol(IpcError::NotPaired))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mismatched_os_uid_rejected_before_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let ep = test_endpoint(&dir, "uid-mismatch.sock");
        let current_uid = nix::unistd::geteuid().as_raw();
        let wrong_uid = current_uid.wrapping_add(1);

        let listener =
            IpcListener::bind_with_policy(&ep, PeerPolicy::RequireUid(wrong_uid)).unwrap();

        let server_task = tokio::spawn(async move { listener.accept().await });

        // Client connects normally; server must reject on SO_PEERCRED / LOCAL_PEERCRED
        // before reading a single byte.
        let _client = IpcConnection::connect(&ep).await.unwrap();

        let accept_res = server_task.await.unwrap();
        assert!(matches!(
            accept_res,
            Err(IpcTransportError::PeerCredentialMismatch { .. })
        ));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn mismatched_windows_sid_rejected_before_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let ep = test_endpoint(&dir, "sid-mismatch");
        let listener = IpcListener::bind_with_policy(
            &ep,
            PeerPolicy::RequireSid("S-1-5-21-0-0-0-99999".into()),
        )
        .unwrap();

        let server_task = tokio::spawn(async move { listener.accept().await });
        let _client = IpcConnection::connect(&ep).await.unwrap();

        let accept_res = server_task.await.unwrap();
        assert!(matches!(
            accept_res,
            Err(IpcTransportError::PeerCredentialMismatch { .. })
        ));
    }
}
