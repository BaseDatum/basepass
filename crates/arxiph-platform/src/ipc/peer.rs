// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Operating-system peer credential inspection and authorization policy.
//!
//! - **Linux:** `SO_PEERCRED` (`euid`, `egid`, `pid`) via `interprocess::local_socket::traits::StreamCommon::peer_creds`.
//! - **macOS:** `LOCAL_PEERCRED` (`xucred`: `euid`, `egid`) via `interprocess` plus
//!   `LOCAL_PEERPID` (`pid`) via safe `nix::sys::socket::getsockopt` — zero `unsafe` on Unix.
//! - **Windows:** `GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId` via
//!   `interprocess`, followed by `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` ->
//!   `OpenProcessToken(TOKEN_QUERY)` -> `GetTokenInformation(TokenUser)` -> `EqualSid`
//!   against the current process's user SID via `windows-sys`.

use interprocess::local_socket::tokio::Stream as LocalSocketStream;
use interprocess::local_socket::traits::StreamCommon;

use crate::ipc::IpcTransportError;

/// Verified OS-level identity of a connected local IPC peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Effective Unix user ID (`SO_PEERCRED` / `LOCAL_PEERCRED`).
    pub uid: Option<u32>,
    /// Effective Unix group ID.
    pub gid: Option<u32>,
    /// Peer process ID (`SO_PEERCRED` on Linux, `LOCAL_PEERPID` on macOS, `GetNamedPipe*ProcessId` on Windows).
    pub pid: Option<u32>,
    /// Canonical Windows user SID string (`S-1-5-21-...`) verified from the peer's process token.
    pub windows_sid: Option<String>,
}

/// Authorization policy enforced on every accepted or connected local IPC stream
/// before any handshake bytes are exchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PeerPolicy {
    /// Require the peer to run under the exact same OS user as this process
    /// (current `geteuid()` on Unix, current `TokenUser` SID via `EqualSid` on Windows).
    #[default]
    SameCurrentUser,
    /// Require a specific Unix UID (primarily for testing UID-mismatch rejection).
    #[cfg(unix)]
    RequireUid(u32),
    /// Require a specific Windows SID string (primarily for testing SID-mismatch rejection).
    #[cfg(windows)]
    RequireSid(String),
}

/// Inspect OS peer credentials on `stream` and verify them against `policy`.
///
/// Rejects the peer immediately with [`IpcTransportError::PeerCredentialMismatch`] if the
/// OS user identity does not satisfy `policy`.
pub fn verify_peer_credentials(
    stream: &LocalSocketStream,
    policy: &PeerPolicy,
) -> Result<PeerIdentity, IpcTransportError> {
    #[cfg(unix)]
    {
        verify_unix_peer(stream, policy)
    }
    #[cfg(windows)]
    {
        verify_windows_peer(stream, policy)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (stream, policy);
        Err(IpcTransportError::UnsupportedPlatform)
    }
}

#[cfg(unix)]
fn verify_unix_peer(
    stream: &LocalSocketStream,
    policy: &PeerPolicy,
) -> Result<PeerIdentity, IpcTransportError> {
    let creds = stream
        .peer_creds()
        .map_err(IpcTransportError::PeerCredentialLookup)?;

    let peer_uid = creds.euid().ok_or_else(|| {
        IpcTransportError::PeerCredentialLookup(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "OS did not report peer effective UID",
        ))
    })?;
    let peer_gid = creds.egid();

    // Only Apple targets fill the PID in below.
    #[cfg_attr(not(target_vendor = "apple"), allow(unused_mut))]
    let mut peer_pid = creds.pid().and_then(|p| u32::try_from(p).ok());

    // On macOS/Apple targets, `LOCAL_PEERCRED` (`xucred`) provides UID/GID while
    // `LOCAL_PEERPID` provides the peer PID cleanly via safe `nix` getsockopt.
    #[cfg(target_vendor = "apple")]
    if peer_pid.is_none() {
        let LocalSocketStream::UdSocket(uds) = stream;
        if let Ok(raw_pid) =
            nix::sys::socket::getsockopt(uds.inner(), nix::sys::socket::sockopt::LocalPeerPid)
            && let Ok(pid_u32) = u32::try_from(raw_pid)
        {
            peer_pid = Some(pid_u32);
        }
    }

    let expected_uid = match policy {
        PeerPolicy::SameCurrentUser => nix::unistd::geteuid().as_raw(),
        PeerPolicy::RequireUid(uid) => *uid,
    };

    if peer_uid != expected_uid {
        return Err(IpcTransportError::PeerCredentialMismatch {
            detail: format!("peer UID {peer_uid} does not match expected UID {expected_uid}"),
        });
    }

    Ok(PeerIdentity {
        uid: Some(peer_uid),
        gid: peer_gid,
        pid: peer_pid,
        windows_sid: None,
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_windows_peer(
    stream: &LocalSocketStream,
    policy: &PeerPolicy,
) -> Result<PeerIdentity, IpcTransportError> {
    use std::io;
    use windows_sys::Win32::Security::EqualSid;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    use crate::ipc::security::{
        OwnedWinHandle, query_current_process_token_user, query_process_token_user,
        sid_buffer_to_string,
    };

    let creds = stream
        .peer_creds()
        .map_err(IpcTransportError::PeerCredentialLookup)?;
    let pid = creds.pid().ok_or_else(|| {
        IpcTransportError::PeerCredentialLookup(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows named pipe did not report peer process ID",
        ))
    })?;

    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` opens a read-only handle
    // to inspect the peer process's security token; wrapped in `OwnedWinHandle` for cleanup.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw_proc.is_null() {
        return Err(IpcTransportError::PeerCredentialLookup(
            io::Error::last_os_error(),
        ));
    }
    let proc_handle = OwnedWinHandle(raw_proc);

    let peer_token = query_process_token_user(proc_handle.0)?;
    let peer_sid_str = sid_buffer_to_string(&peer_token)?;

    match policy {
        PeerPolicy::SameCurrentUser => {
            let own_token = query_current_process_token_user()?;
            // SAFETY: Both `sid_ptr()` pointers come from valid `TokenUserBuffer`s owned in this scope.
            let equal = unsafe { EqualSid(peer_token.sid_ptr(), own_token.sid_ptr()) };
            if equal == 0 {
                return Err(IpcTransportError::PeerCredentialMismatch {
                    detail: "peer Windows user SID does not match current user SID".into(),
                });
            }
        }
        PeerPolicy::RequireSid(expected_sid) => {
            if &peer_sid_str != expected_sid {
                return Err(IpcTransportError::PeerCredentialMismatch {
                    detail: format!(
                        "peer Windows SID {peer_sid_str} does not match expected SID {expected_sid}"
                    ),
                });
            }
        }
    }

    Ok(PeerIdentity {
        uid: None,
        gid: None,
        pid: Some(pid),
        windows_sid: Some(peer_sid_str),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_same_current_user() {
        assert_eq!(PeerPolicy::default(), PeerPolicy::SameCurrentUser);
    }
}
