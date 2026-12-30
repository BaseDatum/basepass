// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! OS-hardened desktop OpenSSH agent transport (`Seam W4-S3`):
//! - **Unix (Linux / macOS / BSD):** `0o700` non-symlink parent directory + `0o600` Unix
//!   domain socket + mandatory OS peer UID/PID check via `basepass_platform::ipc::verify_peer_credentials`
//!   (`SO_PEERCRED` / `LOCAL_PEERCRED` + `LOCAL_PEERPID`) before reading wire byte 0.
//! - **Windows:** Named pipe `\\.\pipe\basepass-ssh-agent-<SID>` (with explicit override
//!   support, e.g. `\\.\pipe\openssh-ssh-agent`) protected by a user-only SDDL DACL
//!   `D:P(A;;GA;;;<USER_SID>)` + mandatory client SID check via `verify_peer_credentials`
//!   (`GetNamedPipeClientProcessId` + `TokenUser` `EqualSid`) before reading wire byte 0.
//! - Strictly `#![forbid(unsafe_code)]`.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use basepass_store::BasePassVault;
use tokio::sync::watch;

use crate::agent::{BasePassSshAgent, SshApprovalGate};
use crate::error::SshAgentError;

/// Prefix of Windows named pipe paths (`\\.\pipe\`).
const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Prefix used by `basepass_platform::ipc::default_ipc_endpoint()` on Windows.
#[cfg(any(windows, test))]
const WINDOWS_IPC_PIPE_PREFIX: &str = "basepass-ipc-";

/// Prefix used by BasePass's default Windows OpenSSH agent named pipe.
#[cfg(any(windows, test))]
const WINDOWS_SSH_PIPE_PREFIX: &str = "basepass-ssh-agent-";

/// Maximum safe Unix `sun_path` length on macOS (`sizeof(sockaddr_un.sun_path) == 104`).
#[cfg(target_os = "macos")]
const MAX_MACOS_SOCKET_PATH_BYTES: usize = 100;

/// OpenSSH agent endpoint (`UnixPath` on Linux/macOS with `0700` dir + `0600` socket;
/// Windows Named Pipe `\\.\pipe\basepass-ssh-agent-<SID>` with user-only DACL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAgentEndpoint {
    UnixPath(PathBuf),
    NamedPipe(String),
}

impl SshAgentEndpoint {
    /// Format this endpoint as the canonical value suitable for `SSH_AUTH_SOCK`.
    #[must_use]
    pub fn ssh_auth_sock_value(&self) -> String {
        match self {
            Self::UnixPath(path) => path.display().to_string(),
            Self::NamedPipe(name) => {
                format_windows_pipe_path(name).unwrap_or_else(|_| name.clone())
            }
        }
    }
}

impl fmt::Display for SshAgentEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.ssh_auth_sock_value())
    }
}

/// Normalize a Windows named pipe identifier (`\\.\pipe\<name>` or bare `<name>`) into the
/// bare namespace name expected by `interprocess::local_socket::GenericNamespaced`.
pub(crate) fn windows_pipe_namespace_name(raw: &str) -> Result<String, SshAgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SshAgentError::Transport(
            "Windows named pipe name must not be empty".to_owned(),
        ));
    }

    let bare = if trimmed.len() >= WINDOWS_PIPE_PREFIX.len()
        && trimmed[..WINDOWS_PIPE_PREFIX.len()].eq_ignore_ascii_case(WINDOWS_PIPE_PREFIX)
    {
        &trimmed[WINDOWS_PIPE_PREFIX.len()..]
    } else {
        trimmed
    };

    if bare.is_empty()
        || bare.contains('\0')
        || bare.contains('\\')
        || bare.contains('/')
        || bare.contains("..")
    {
        return Err(SshAgentError::Transport(
            "invalid Windows named pipe identifier".to_owned(),
        ));
    }

    Ok(bare.to_owned())
}

/// Format a validated Windows named pipe name as `\\.\pipe\<name>`.
pub(crate) fn format_windows_pipe_path(raw: &str) -> Result<String, SshAgentError> {
    let bare = windows_pipe_namespace_name(raw)?;
    Ok(format!("{WINDOWS_PIPE_PREFIX}{bare}"))
}

/// Derive the default BasePass Windows SSH agent named pipe path
/// (`\\.\pipe\basepass-ssh-agent-<SID>`) from `basepass-platform`'s Windows IPC pipe name
/// (`basepass-ipc-<SID>`).
#[cfg(any(windows, test))]
pub(crate) fn derive_windows_ssh_pipe_from_ipc_name(
    ipc_pipe_name: &str,
) -> Result<String, SshAgentError> {
    let bare = windows_pipe_namespace_name(ipc_pipe_name)?;
    let sid = bare.strip_prefix(WINDOWS_IPC_PIPE_PREFIX).ok_or_else(|| {
        SshAgentError::Transport(
            "unexpected Windows IPC pipe name format when resolving user SID".to_owned(),
        )
    })?;
    if sid.is_empty() {
        return Err(SshAgentError::Transport(
            "resolved empty Windows user SID".to_owned(),
        ));
    }
    Ok(format!(
        "{WINDOWS_PIPE_PREFIX}{WINDOWS_SSH_PIPE_PREFIX}{sid}"
    ))
}

/// Resolve the OS-appropriate default desktop OpenSSH agent endpoint:
/// - **Linux / BSD:** sibling `ssh-agent.sock` in the BasePass runtime directory.
/// - **macOS:** sibling `ssh-agent.sock` in the App Group or Application Support directory,
///   with a `$TMPDIR/basepass-<uid>/ssh-agent.sock` fallback if the path would exceed macOS's
///   104-byte `sun_path` limit.
/// - **Windows:** `\\.\pipe\basepass-ssh-agent-<CURRENT_USER_SID>` (never clashing with
///   Microsoft's built-in `\\.\pipe\openssh-ssh-agent` service unless explicitly overridden).
pub fn default_ssh_agent_endpoint() -> Result<SshAgentEndpoint, SshAgentError> {
    #[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
    {
        use basepass_platform::ipc::{IpcEndpoint, default_ipc_endpoint};

        let ipc_ep = default_ipc_endpoint()
            .map_err(|e| SshAgentError::Transport(format!("failed to resolve IPC dir: {e}")))?;
        let IpcEndpoint::UnixPath(ipc_path) = ipc_ep else {
            return Err(SshAgentError::Transport(
                "expected UnixPath IPC endpoint on Unix platform".to_owned(),
            ));
        };
        let parent = ipc_path.parent().ok_or_else(|| {
            SshAgentError::Transport("resolved IPC socket path has no parent directory".to_owned())
        })?;
        let candidate = parent.join(crate::DEFAULT_SSH_AGENT_SOCKET_FILENAME);

        #[cfg(target_os = "macos")]
        if candidate.as_os_str().len() > MAX_MACOS_SOCKET_PATH_BYTES {
            let uid = nix::unistd::geteuid().as_raw();
            return Ok(SshAgentEndpoint::UnixPath(
                std::env::temp_dir()
                    .join(format!("basepass-{uid}"))
                    .join(crate::DEFAULT_SSH_AGENT_SOCKET_FILENAME),
            ));
        }

        Ok(SshAgentEndpoint::UnixPath(candidate))
    }

    #[cfg(windows)]
    {
        use basepass_platform::ipc::{IpcEndpoint, default_ipc_endpoint};

        let ipc_ep = default_ipc_endpoint()
            .map_err(|e| SshAgentError::Transport(format!("failed to resolve user SID: {e}")))?;
        let IpcEndpoint::NamedPipe(ipc_name) = ipc_ep else {
            return Err(SshAgentError::Transport(
                "expected NamedPipe IPC endpoint on Windows platform".to_owned(),
            ));
        };
        let pipe_path = derive_windows_ssh_pipe_from_ipc_name(&ipc_name)?;
        Ok(SshAgentEndpoint::NamedPipe(pipe_path))
    }

    #[cfg(not(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows)))]
    {
        Err(SshAgentError::Transport(
            "OpenSSH agent transport is only supported on desktop platforms".to_owned(),
        ))
    }
}

/// Bind and serve `BasePassSshAgent` over Unix socket (`0700` dir / `0600` sock + OS peer UID check)
/// or Windows named pipe (`D:P(A;;GA;;;<USER_SID>)` + client SID check) until shutdown signal.
pub struct SshAgentServerHandle {
    endpoint: SshAgentEndpoint,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl fmt::Debug for SshAgentServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshAgentServerHandle")
            .field("endpoint", &self.endpoint)
            .field("running", &self.task.is_some())
            .finish()
    }
}

impl SshAgentServerHandle {
    /// Bind the local OpenSSH agent listener (using [`default_ssh_agent_endpoint`] when
    /// `endpoint` is `None`) and spawn the background Tokio accept loop.
    pub fn start(
        endpoint: Option<SshAgentEndpoint>,
        vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        approval_gate: Arc<dyn SshApprovalGate>,
    ) -> Result<Self, SshAgentError> {
        let resolved = match endpoint {
            Some(ep) => ep,
            None => default_ssh_agent_endpoint()?,
        };

        #[cfg(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows))]
        {
            use basepass_platform::ipc::{PeerPolicy, verify_peer_credentials};

            let rt = tokio::runtime::Handle::try_current().map_err(|e| {
                SshAgentError::Transport(format!(
                    "Tokio runtime is required to start SSH agent server: {e}"
                ))
            })?;

            let (listener, canonical_endpoint) = bind_desktop_listener(&resolved)?;
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

            let task = rt.spawn(async move {
                use interprocess::local_socket::tokio::prelude::*;

                loop {
                    let stream = tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = listener.accept() => match res {
                            Ok(stream) => stream,
                            Err(_) => continue,
                        },
                    };

                    // Verify OS peer UID / Windows SID BEFORE reading wire byte 0.
                    let peer = match verify_peer_credentials(&stream, &PeerPolicy::SameCurrentUser)
                    {
                        Ok(peer) => peer,
                        Err(_) => {
                            drop(stream);
                            continue;
                        }
                    };

                    let session =
                        BasePassSshAgent::new(Arc::clone(&vault_slot), Arc::clone(&approval_gate))
                            .with_peer_pid(peer.pid);

                    tokio::spawn(async move {
                        serve_agent_stream(stream, session).await;
                    });
                }
            });

            Ok(Self {
                endpoint: canonical_endpoint,
                shutdown_tx,
                task: Some(task),
            })
        }

        #[cfg(not(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows)))]
        {
            let _ = (resolved, vault_slot, approval_gate);
            Err(SshAgentError::Transport(
                "OpenSSH agent transport is only supported on desktop platforms".to_owned(),
            ))
        }
    }

    /// Borrow the bound [`SshAgentEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &SshAgentEndpoint {
        &self.endpoint
    }

    /// Stop the OpenSSH agent accept loop cleanly and remove any bound Unix socket file.
    pub fn stop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        cleanup_unix_socket(&self.endpoint);
    }
}

impl Drop for SshAgentServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        cleanup_unix_socket(&self.endpoint);
    }
}

#[cfg(unix)]
fn cleanup_unix_socket(endpoint: &SshAgentEndpoint) {
    use std::os::unix::fs::FileTypeExt as _;

    if let SshAgentEndpoint::UnixPath(path) = endpoint
        && let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(not(unix))]
fn cleanup_unix_socket(_endpoint: &SshAgentEndpoint) {}

#[cfg(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows))]
async fn serve_agent_stream<S>(stream: S, mut session: BasePassSshAgent)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures::{SinkExt as _, TryStreamExt as _};
    use ssh_agent_lib::agent::Session as _;
    use ssh_agent_lib::codec::Codec;
    use ssh_agent_lib::error::AgentError;
    use ssh_agent_lib::proto::message::{Request, Response};
    use tokio_util::codec::Framed;

    let mut framed = Framed::new(stream, Codec::<Request, Response>::default());
    while let Ok(Some(request)) = framed.try_next().await {
        let response = match session.handle(request).await {
            Ok(resp) => resp,
            Err(AgentError::ExtensionFailure) => Response::ExtensionFailure,
            Err(_) => Response::Failure,
        };
        if framed.send(response).await.is_err() {
            break;
        }
    }
}

#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
fn ensure_secure_socket_dir(socket_path: &std::path::Path) -> Result<(), SshAgentError> {
    use std::fs::{self, DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    let parent = socket_path.parent().ok_or_else(|| {
        SshAgentError::Transport("Unix SSH agent socket path has no parent directory".to_owned())
    })?;

    if !parent.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(parent)?;
    }

    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SshAgentError::Transport(
            "SSH agent socket directory must be a real directory, not a symlink".to_owned(),
        ));
    }

    let expected_uid = nix::unistd::geteuid().as_raw();
    if meta.uid() != expected_uid {
        return Err(SshAgentError::Transport(
            "SSH agent socket directory is not owned by the current user".to_owned(),
        ));
    }

    if (meta.mode() & 0o777) != 0o700 {
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }

    if let Ok(sock_meta) = fs::symlink_metadata(socket_path)
        && sock_meta.file_type().is_symlink()
    {
        return Err(SshAgentError::Transport(
            "SSH agent socket path must not be a symlink".to_owned(),
        ));
    }

    Ok(())
}

#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
fn bind_desktop_listener(
    endpoint: &SshAgentEndpoint,
) -> Result<
    (
        interprocess::local_socket::tokio::Listener,
        SshAgentEndpoint,
    ),
    SshAgentError,
> {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    use interprocess::local_socket::tokio::prelude::*;
    use interprocess::local_socket::{GenericFilePath, ListenerOptions};

    let SshAgentEndpoint::UnixPath(path) = endpoint else {
        return Err(SshAgentError::Transport(
            "NamedPipe endpoint is only supported on Windows".to_owned(),
        ));
    };

    ensure_secure_socket_dir(path)?;

    let name = path
        .as_os_str()
        .to_fs_name::<GenericFilePath>()
        .map_err(|e| SshAgentError::Transport(format!("invalid Unix socket path: {e}")))?;

    let opts = ListenerOptions::new()
        .name(name)
        .reclaim_name(true)
        .try_overwrite(true)
        .max_spin_time(Duration::from_millis(250));

    #[cfg(target_os = "linux")]
    let opts = {
        use interprocess::os::unix::local_socket::ListenerOptionsExt as _;
        opts.mode(0o600)
    };

    let listener = opts.create_tokio()?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;

    Ok((listener, SshAgentEndpoint::UnixPath(path.clone())))
}

#[cfg(windows)]
fn bind_desktop_listener(
    endpoint: &SshAgentEndpoint,
) -> Result<
    (
        interprocess::local_socket::tokio::Listener,
        SshAgentEndpoint,
    ),
    SshAgentError,
> {
    use std::time::Duration;

    use basepass_platform::ipc::{IpcEndpoint, default_ipc_endpoint};
    use interprocess::local_socket::tokio::prelude::*;
    use interprocess::local_socket::{GenericNamespaced, ListenerOptions};
    use interprocess::os::windows::local_socket::ListenerOptionsExt as _;
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use widestring::U16CString;

    let SshAgentEndpoint::NamedPipe(raw_pipe) = endpoint else {
        return Err(SshAgentError::Transport(
            "UnixPath endpoint is not supported on Windows".to_owned(),
        ));
    };

    let bare_pipe = windows_pipe_namespace_name(raw_pipe)?;
    let canonical_pipe = format_windows_pipe_path(&bare_pipe)?;

    let ipc_ep = default_ipc_endpoint()
        .map_err(|e| SshAgentError::Transport(format!("failed to query current user SID: {e}")))?;
    let IpcEndpoint::NamedPipe(ipc_name) = ipc_ep else {
        return Err(SshAgentError::Transport(
            "expected NamedPipe IPC endpoint on Windows".to_owned(),
        ));
    };
    let sid = ipc_name
        .strip_prefix(WINDOWS_IPC_PIPE_PREFIX)
        .ok_or_else(|| {
            SshAgentError::Transport("failed to extract current user SID from IPC endpoint".into())
        })?;

    let sddl = format!("D:P(A;;GA;;;{sid})");
    let wide = U16CString::from_str(&sddl).map_err(|_| {
        SshAgentError::Transport("Windows user SID contained an interior NUL".to_owned())
    })?;
    let sd = SecurityDescriptor::deserialize(&wide)
        .map_err(|e| SshAgentError::Transport(format!("Windows DACL SDDL parse failed: {e}")))?;

    let name = bare_pipe
        .as_str()
        .to_ns_name::<GenericNamespaced>()
        .map_err(|e| SshAgentError::Transport(format!("invalid Windows named pipe name: {e}")))?;

    let listener = ListenerOptions::new()
        .name(name)
        .reclaim_name(true)
        .try_overwrite(true)
        .max_spin_time(Duration::from_millis(250))
        .security_descriptor(sd)
        .create_tokio()?;

    Ok((listener, SshAgentEndpoint::NamedPipe(canonical_pipe)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pipe_name_normalization_and_validation() {
        assert_eq!(
            windows_pipe_namespace_name(r"\\.\pipe\openssh-ssh-agent").unwrap(),
            "openssh-ssh-agent"
        );
        assert_eq!(
            windows_pipe_namespace_name("basepass-ssh-agent-S-1-5-21-1001").unwrap(),
            "basepass-ssh-agent-S-1-5-21-1001"
        );
        assert_eq!(
            format_windows_pipe_path("openssh-ssh-agent").unwrap(),
            r"\\.\pipe\openssh-ssh-agent"
        );
        assert_eq!(
            derive_windows_ssh_pipe_from_ipc_name("basepass-ipc-S-1-5-21-1234-5678").unwrap(),
            r"\\.\pipe\basepass-ssh-agent-S-1-5-21-1234-5678"
        );
        assert!(windows_pipe_namespace_name("").is_err());
        assert!(windows_pipe_namespace_name(r"\\.\pipe\").is_err());
        assert!(windows_pipe_namespace_name(r"\\.\pipe\foo\bar").is_err());
        assert!(windows_pipe_namespace_name("../escape").is_err());
        assert!(derive_windows_ssh_pipe_from_ipc_name("wrong-prefix-S-1-5").is_err());
    }
}
