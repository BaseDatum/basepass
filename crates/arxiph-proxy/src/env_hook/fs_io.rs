// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Safe bounded file I/O, BLAKE3 manifest hashing, and atomic `0o600` persistence helpers for
//! the `.arxiph` hook trust store.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

/// Maximum allowed byte size of a `.arxiph` project manifest file (64 KiB).
pub const MAX_ARXIPH_MANIFEST_BYTES: u64 = 64 * 1024;

/// Read a `.arxiph` manifest file once (refusing symlinks and oversized files), canonicalize its
/// path, and compute its lowercase hex BLAKE3 digest.
pub(crate) fn read_and_hash_manifest(path: &Path) -> Result<(PathBuf, Vec<u8>, String), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to evaluate symlinked .arxiph file '{}'",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "refusing to evaluate non-regular .arxiph path '{}'",
            path.display()
        ));
    }
    if meta.len() > MAX_ARXIPH_MANIFEST_BYTES {
        return Err(format!(
            ".arxiph file '{}' exceeds maximum {MAX_ARXIPH_MANIFEST_BYTES} bytes",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("failed to canonicalize {}: {e}", path.display()))?;
    let bytes = read_regular_file_bounded(&canonical, MAX_ARXIPH_MANIFEST_BYTES)?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    Ok((canonical, bytes, hash))
}

/// Read a regular file into memory up to `max_bytes`, rejecting oversized or non-regular files.
pub(crate) fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

/// Ensure `dir` exists, is not a symlink, and on Unix has strict `0o700` owner-only permissions.
pub(crate) fn ensure_owner_only_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(dir)
                .map_err(|e| format!("failed creating '{}': {e}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("failed inspecting '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "trust store directory '{}' must be a real directory (not a symlink)",
                dir.display()
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed setting 0o700 on '{}': {e}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        if !dir.exists() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("failed creating '{}': {e}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("failed inspecting '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "trust store directory '{}' must be a real directory (not a symlink)",
                dir.display()
            ));
        }
    }
    Ok(())
}

/// Atomically persist `payload` to `dest` via a unique `0o600` sibling temp file (`create_new`).
pub(crate) fn write_atomic_private_file(dest: &Path, payload: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "hook trust store path '{}' has no parent directory",
                dest.display()
            )
        })?;
    ensure_owner_only_dir(parent)?;

    if let Ok(existing) = fs::symlink_metadata(dest)
        && (existing.file_type().is_symlink() || !existing.is_file())
    {
        return Err(format!(
            "refusing to overwrite non-regular hook trust store '{}'",
            dest.display()
        ));
    }

    let mut rand_bytes = [0u8; 12];
    getrandom::fill(&mut rand_bytes)
        .map_err(|e| format!("failed generating temp file entropy: {e}"))?;
    let mut suffix = String::with_capacity(24);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".hook-allowlist.{suffix}.tmp"));

    let write_result = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|e| {
            format!(
                "failed creating temp trust store '{}': {e}",
                tmp_path.display()
            )
        })?;
        file.write_all(payload)
            .map_err(|e| format!("failed writing temp trust store: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed syncing temp trust store: {e}"))?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed finalizing hook trust store '{}': {err}",
            dest.display()
        ));
    }
    Ok(())
}
