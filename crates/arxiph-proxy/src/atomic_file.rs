// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Atomic, symlink-rejecting, owner-only (`0o600`) file writes for secret-bearing configs and
//! local proxy state. Pure safe Rust (`#![forbid(unsafe_code)]`).

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// Maximum random filename collision retries when allocating a sibling temp file.
const MAX_TEMP_FILE_ATTEMPTS: usize = 8;

/// Verify that `path`, if it exists, is a regular file and NOT a symlink.
/// Returns `Ok(true)` if the regular file exists, `Ok(false)` if it does not exist.
pub(crate) fn check_regular_or_missing(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to access symlink at '{}'",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "path '{}' exists and is not a regular file",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("failed to inspect '{}': {err}", path.display())),
    }
}

/// Ensure parent directory `dir` exists and is a real directory (not a symlink).
/// Newly created directories receive `0o700` permissions on Unix when `restrict_new_dir` is set.
pub(crate) fn ensure_real_dir(dir: &Path, restrict_new_dir: bool) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::fs::DirBuilder;
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            if restrict_new_dir {
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|e| format!("failed to create directory '{}': {e}", dir.display()))?;
        }
        #[cfg(not(unix))]
        {
            let _ = restrict_new_dir;
            fs::create_dir_all(dir)
                .map_err(|e| format!("failed to create directory '{}': {e}", dir.display()))?;
        }
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed to inspect directory '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "refusing to use non-directory or symlink parent '{}'",
            dir.display()
        ));
    }
    Ok(())
}

/// Read a regular file into a `String`, failing closed on symlinks or non-regular files.
pub(crate) fn read_regular_file_to_string(path: &Path) -> Result<String, String> {
    if !check_regular_or_missing(path)? {
        return Err(format!("file '{}' does not exist", path.display()));
    }
    fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))
}

/// Read a regular file into raw bytes, failing closed on symlinks or non-regular files.
pub(crate) fn read_regular_file_bytes(path: &Path) -> Result<Vec<u8>, String> {
    if !check_regular_or_missing(path)? {
        return Err(format!("file '{}' does not exist", path.display()));
    }
    fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))
}

/// Delete a file if present, rejecting symlinks and treating `NotFound` as success.
pub(crate) fn remove_regular_file_if_exists(path: &Path) -> Result<(), String> {
    if !check_regular_or_missing(path)? {
        return Ok(());
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove '{}': {err}", path.display())),
    }
}

/// Atomically write `bytes` to `path` via a freshly created (`O_CREAT | O_EXCL`) sibling temp
/// file with owner-only `0o600` permissions on Unix, rejecting symlinks on both parent and target
/// and propagating permission errors instead of discarding them.
pub(crate) fn write_private_file_atomic(
    path: &Path,
    bytes: &[u8],
    restrict_new_parent_dir: bool,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("target path '{}' has no parent directory", path.display()))?;
    ensure_real_dir(parent, restrict_new_parent_dir)?;
    let _ = check_regular_or_missing(path)?;

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("arxiph-file");

    let (tmp_path, mut tmp_file) = create_unique_private_temp_file(parent, base_name)?;

    let write_res = (|| -> Result<(), String> {
        tmp_file
            .write_all(bytes)
            .map_err(|e| format!("failed writing temp file '{}': {e}", tmp_path.display()))?;
        tmp_file
            .sync_all()
            .map_err(|e| format!("failed syncing temp file '{}': {e}", tmp_path.display()))?;
        drop(tmp_file);

        enforce_owner_only_permissions(&tmp_path)?;
        // Re-check target immediately before rename to narrow symlink race window.
        let _ = check_regular_or_missing(path)?;
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed replacing '{}': {e}", path.display()))?;
        enforce_owner_only_permissions(path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn create_unique_private_temp_file(
    parent: &Path,
    base_name: &str,
) -> Result<(PathBuf, fs::File), String> {
    for _ in 0..MAX_TEMP_FILE_ATTEMPTS {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| format!("CSPRNG failed creating private temp file: {e}"))?;
        let suffix = encode_lower_hex(&nonce);
        let candidate = parent.join(format!(".{base_name}.tmp.{suffix}"));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temp file '{}': {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err("exhausted attempts to allocate unique temporary file".to_owned())
}

fn enforce_owner_only_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            format!(
                "failed setting 0600 permissions on '{}': {e}",
                path.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
