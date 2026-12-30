// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! OS-specific socket directory hardening (`0700` dir / `0600` Unix socket) and Windows
//! named-pipe user-SID DACL (`SecurityDescriptor`) construction.

#[cfg(unix)]
use std::fs::{self, DirBuilder, Permissions};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;

use crate::ipc::IpcTransportError;

/// Ensure the parent directory of a Unix domain socket exists, is not a symlink, is owned
/// by the current effective UID, and has strict `0700` permissions.
#[cfg(unix)]
pub(crate) fn ensure_secure_socket_dir(socket_path: &Path) -> Result<(), IpcTransportError> {
    let parent = socket_path.parent().ok_or_else(|| {
        IpcTransportError::InvalidEndpoint("Unix socket path has no parent directory".into())
    })?;

    if !parent.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(parent)?;
    }

    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(IpcTransportError::InsecureEndpoint(
            "IPC socket directory must be a real directory, not a symlink",
        ));
    }

    let expected_uid = nix::unistd::geteuid().as_raw();
    if meta.uid() != expected_uid {
        return Err(IpcTransportError::InsecureEndpoint(
            "IPC socket directory is not owned by the current user",
        ));
    }

    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }

    // Refuse to overwrite or follow a symlink placed at the socket path itself.
    if let Ok(sock_meta) = fs::symlink_metadata(socket_path)
        && sock_meta.file_type().is_symlink()
    {
        return Err(IpcTransportError::InsecureEndpoint(
            "IPC socket path must not be a symlink",
        ));
    }

    Ok(())
}

/// Apply `0600` owner-only permissions to a bound Unix domain socket file.
#[cfg(unix)]
pub(crate) fn tighten_socket_permissions(socket_path: &Path) -> Result<(), IpcTransportError> {
    fs::set_permissions(socket_path, Permissions::from_mode(0o600))?;
    Ok(())
}

/// Construct a Windows [`SecurityDescriptor`] with a protected DACL (`D:P`) granting
/// Generic All (`GA`) exclusively to the current process user's SID.
///
/// Format: `D:P(A;;GA;;;<USER_SID>)`. All other local users, services, and network logons
/// are denied access by the OS kernel before `accept()` even completes.
#[cfg(windows)]
pub(crate) fn current_user_only_security_descriptor()
-> Result<interprocess::os::windows::security_descriptor::SecurityDescriptor, IpcTransportError> {
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use widestring::U16CString;

    let sid = current_process_user_sid_string()?;
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let wide = U16CString::from_str(&sddl).map_err(|_| {
        IpcTransportError::SecuritySetup("current user SID contained an interior NUL".into())
    })?;
    SecurityDescriptor::deserialize(&wide)
        .map_err(|err| IpcTransportError::SecuritySetup(format!("SDDL parse failed: {err}")))
}

/// Query the current Windows process token's user SID as a canonical string (e.g. `S-1-5-21-...`).
#[cfg(windows)]
pub(crate) fn current_process_user_sid_string() -> Result<String, IpcTransportError> {
    let token_buf = query_current_process_token_user()?;
    sid_buffer_to_string(&token_buf)
}

/// RAII wrapper around a Win32 `HANDLE` that closes it on drop.
#[cfg(windows)]
pub(crate) struct OwnedWinHandle(pub(crate) windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedWinHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned valid Win32 handle opened by this module and closed once.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper around a Win32 `HLOCAL` allocation freed via `LocalFree`.
#[cfg(windows)]
struct LocalFreeGuard(windows_sys::Win32::Foundation::HLOCAL);

#[cfg(windows)]
impl Drop for LocalFreeGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW` on the Win32 local heap.
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

/// Aligned buffer storing a `TOKEN_USER` structure and its variable-length trailing `SID`.
#[cfg(windows)]
pub(crate) struct TokenUserBuffer {
    words: Vec<usize>,
}

#[cfg(windows)]
impl TokenUserBuffer {
    /// Return the `PSID` pointer embedded inside the `TOKEN_USER` buffer.
    #[allow(unsafe_code)]
    pub(crate) fn sid_ptr(&self) -> windows_sys::Win32::Security::PSID {
        // SAFETY: `words` is `usize`-aligned (meeting `TOKEN_USER` alignment) and was
        // populated by a successful `GetTokenInformation(..., TokenUser, ...)` call.
        unsafe {
            let token_user = self
                .words
                .as_ptr()
                .cast::<windows_sys::Win32::Security::TOKEN_USER>();
            (*token_user).User.Sid
        }
    }
}

/// Query `TokenUser` for an already-opened Win32 process handle.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn query_process_token_user(
    process_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<TokenUserBuffer, IpcTransportError> {
    use core::mem::size_of;
    use core::ptr;
    use std::io;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenUser};
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `process_handle` is a valid process handle and `raw_token` is a valid out-pointer.
    let ok = unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return Err(IpcTransportError::PeerCredentialLookup(
            io::Error::last_os_error(),
        ));
    }
    let token = OwnedWinHandle(raw_token);

    let mut needed: u32 = 0;
    // SAFETY: Size-query call with null buffer and zero length writes required byte count to `needed`.
    let first = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if first == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(IpcTransportError::PeerCredentialLookup(err));
        }
    }
    let byte_len = needed as usize;
    if byte_len < size_of::<windows_sys::Win32::Security::TOKEN_USER>() {
        return Err(IpcTransportError::SecuritySetup(
            "GetTokenInformation returned unexpectedly small TokenUser size".into(),
        ));
    }

    let word_len = byte_len.div_ceil(size_of::<usize>());
    let mut words = vec![0usize; word_len];
    let buf_bytes = u32::try_from(word_len * size_of::<usize>()).unwrap_or(u32::MAX);

    // SAFETY: `words` is writable and sized to at least `needed` bytes with pointer alignment.
    let second = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            words.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    if second == 0 {
        return Err(IpcTransportError::PeerCredentialLookup(
            io::Error::last_os_error(),
        ));
    }

    Ok(TokenUserBuffer { words })
}

/// Query `TokenUser` for the current process.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn query_current_process_token_user() -> Result<TokenUserBuffer, IpcTransportError> {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that requires no closing.
    let current = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    query_process_token_user(current)
}

/// Convert the SID inside a [`TokenUserBuffer`] to its canonical string form (`S-1-5-...`).
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn sid_buffer_to_string(buf: &TokenUserBuffer) -> Result<String, IpcTransportError> {
    use core::ptr;
    use std::io;
    use widestring::U16CStr;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut raw_str: *mut u16 = ptr::null_mut();
    // SAFETY: `buf.sid_ptr()` points to a valid `SID` owned by `buf`; `raw_str` receives a
    // NUL-terminated UTF-16 string allocated on the Win32 local heap.
    let ok = unsafe { ConvertSidToStringSidW(buf.sid_ptr(), &mut raw_str) };
    if ok == 0 || raw_str.is_null() {
        return Err(IpcTransportError::PeerCredentialLookup(
            io::Error::last_os_error(),
        ));
    }
    let _guard = LocalFreeGuard(raw_str.cast());

    // SAFETY: `ConvertSidToStringSidW` guarantees `raw_str` is a valid NUL-terminated UTF-16 string
    // valid until `_guard` calls `LocalFree`.
    let wide = unsafe { U16CStr::from_ptr_str(raw_str) };
    wide.to_string().map_err(|_| {
        IpcTransportError::SecuritySetup("Windows SID string was not valid UTF-16".into())
    })
}
