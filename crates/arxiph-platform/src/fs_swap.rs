// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Atomic exchange of two existing paths on the same filesystem, used by the self-updater to
//! swap a staged app bundle (or binary) with the installed one in a single step:
//! macOS `renamex_np(RENAME_SWAP)`, Linux (glibc) `renameat2(RENAME_EXCHANGE)`. Elsewhere it
//! returns [`io::ErrorKind::Unsupported`] and the caller falls back to renames with rollback.

use std::io;
use std::path::Path;

/// Atomically exchange `a` and `b` (files or directories, both must exist).
#[cfg(any(target_os = "macos", all(target_os = "linux", target_env = "gnu")))]
#[allow(unsafe_code)]
pub fn exchange(a: &Path, b: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let to_c = |p: &Path| {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    };
    let (a, b) = (to_c(a)?, to_c(b)?);

    #[cfg(target_os = "macos")]
    // SAFETY: `a` and `b` are valid NUL-terminated C strings that outlive the call;
    // `renamex_np` only reads them and takes no other pointers.
    let rc = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };

    #[cfg(target_os = "linux")]
    // SAFETY: `a` and `b` are valid NUL-terminated C strings that outlive the call;
    // `AT_FDCWD` resolves them relative to the working directory; no other pointers.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };

    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    // Filesystems without exchange support (e.g. some network mounts) use the fallback.
    if matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
    ) {
        return Err(io::Error::new(io::ErrorKind::Unsupported, err));
    }
    Err(err)
}

/// No atomic exchange on this platform.
#[cfg(not(any(target_os = "macos", all(target_os = "linux", target_env = "gnu"))))]
pub fn exchange(_a: &Path, _b: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(
    test,
    any(target_os = "macos", all(target_os = "linux", target_env = "gnu"))
))]
mod tests {
    #[test]
    fn exchanges_directories_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::write(a.join("marker"), b"a").unwrap();
        std::fs::write(&b, b"file b").unwrap();
        super::exchange(&a, &b).unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), b"file b");
        assert_eq!(std::fs::read(b.join("marker")).unwrap(), b"a");
        assert!(super::exchange(&a, &dir.path().join("missing")).is_err());
    }
}
