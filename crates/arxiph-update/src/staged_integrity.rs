// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cryptographic integrity checks for staged updates to prevent TOCTOU tampering between
//! `stage()` and `apply()` on shared-writable install directories (such as `/Applications`).

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::UpdateError;
use crate::download::hex;

/// Integrity digest captured right after staging and re-verified immediately before swapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StagedEntryDigest {
    File { size: u64, sha256: [u8; 32] },
    Directory { tree_sha256: [u8; 32] },
}

/// Harden the staging directory against local tampering (no symlinks; `0700` on Unix).
pub(crate) fn restrict_staging_dir(dir: &Path) -> Result<(), UpdateError> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(UpdateError::Integrity(format!(
            "staging path {} is not a real directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Verify the staging directory is still a non-symlink owner-only directory immediately before
/// applying a staged update.
pub(crate) fn verify_staging_dir(dir: &Path) -> Result<(), UpdateError> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(UpdateError::Integrity(format!(
            "staging path {} was replaced with a non-directory before install",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(UpdateError::Integrity(format!(
                "staging directory {} has overly permissive permissions before install",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Verify that a regular file on disk (never a symlink) matches `expected_sha256_hex`.
pub(crate) fn verify_file_sha256_hex(
    path: &Path,
    expected_sha256_hex: &str,
) -> Result<(), UpdateError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(UpdateError::Integrity(format!(
            "payload {} is not a regular file",
            path.display()
        )));
    }
    let (_, digest) = hash_regular_file(path)?;
    let got = hex(&digest);
    if got != expected_sha256_hex {
        return Err(UpdateError::Integrity(format!(
            "payload SHA-256 mismatch before staging: got {got}, expected {expected_sha256_hex}"
        )));
    }
    Ok(())
}

/// Compute an integrity digest over a staged file or directory tree without following a
/// top-level symlink.
pub(crate) fn compute_entry_digest(
    path: &Path,
    is_dir: bool,
) -> Result<StagedEntryDigest, UpdateError> {
    let meta = fs::symlink_metadata(path)?;
    if is_dir {
        if !meta.file_type().is_dir() {
            return Err(UpdateError::Integrity(format!(
                "staged bundle {} is not a directory",
                path.display()
            )));
        }
        let mut hasher = Sha256::new();
        hash_directory_tree(path, Path::new(""), &mut hasher)?;
        Ok(StagedEntryDigest::Directory {
            tree_sha256: hasher.finalize().into(),
        })
    } else {
        if !meta.file_type().is_file() {
            return Err(UpdateError::Integrity(format!(
                "staged artifact {} is not a regular file",
                path.display()
            )));
        }
        let (size, sha256) = hash_regular_file(path)?;
        Ok(StagedEntryDigest::File { size, sha256 })
    }
}

/// Re-compute and compare the staged entry's digest against `expected` right before swap.
pub(crate) fn verify_entry_digest(
    path: &Path,
    expected: &StagedEntryDigest,
) -> Result<(), UpdateError> {
    let is_dir = matches!(expected, StagedEntryDigest::Directory { .. });
    let actual = compute_entry_digest(path, is_dir)?;
    if actual != *expected {
        return Err(UpdateError::Integrity(format!(
            "staged update artifact {} was modified before install (TOCTOU)",
            path.display()
        )));
    }
    Ok(())
}

fn hash_regular_file(path: &Path) -> Result<(u64, [u8; 32]), UpdateError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size = size
            .checked_add(n as u64)
            .ok_or_else(|| UpdateError::Integrity("staged file size overflow".to_owned()))?;
        hasher.update(&buf[..n]);
    }
    Ok((size, hasher.finalize().into()))
}

fn hash_directory_tree(
    root: &Path,
    rel_dir: &Path,
    hasher: &mut Sha256,
) -> Result<(), UpdateError> {
    let current = if rel_dir.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_dir)
    };
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in fs::read_dir(&current)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, full_path) in entries {
        let rel_path = if rel_dir.as_os_str().is_empty() {
            std::path::PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let rel_bytes = rel_path.to_string_lossy();
        let meta = fs::symlink_metadata(&full_path)?;
        let ftype = meta.file_type();
        let mode = unix_mode(&meta);

        hash_len_prefixed(hasher, rel_bytes.as_bytes());
        hasher.update(mode.to_be_bytes());

        if ftype.is_file() {
            hasher.update(b"F");
            let (size, digest) = hash_regular_file(&full_path)?;
            hasher.update(size.to_be_bytes());
            hasher.update(digest);
        } else if ftype.is_dir() {
            hasher.update(b"D");
            hash_directory_tree(root, &rel_path, hasher)?;
        } else if ftype.is_symlink() {
            hasher.update(b"L");
            let target = fs::read_link(&full_path)?;
            hash_len_prefixed(hasher, target.to_string_lossy().as_bytes());
        } else {
            return Err(UpdateError::Integrity(format!(
                "staged bundle contains unsupported special entry {}",
                full_path.display()
            )));
        }
    }
    Ok(())
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

#[cfg(unix)]
fn unix_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn unix_mode(_meta: &fs::Metadata) -> u32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_file_tampering_and_bundle_modifications() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("arxiph-app");
        fs::write(&file, b"verified binary").unwrap();
        let digest = compute_entry_digest(&file, false).unwrap();
        verify_entry_digest(&file, &digest).unwrap();

        fs::write(&file, b"tampered binary").unwrap();
        assert!(matches!(
            verify_entry_digest(&file, &digest),
            Err(UpdateError::Integrity(_))
        ));

        let bundle = dir.path().join("Arxiph.app");
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        fs::write(bundle.join("Contents/MacOS/arxiph-app"), b"app").unwrap();
        let bundle_digest = compute_entry_digest(&bundle, true).unwrap();
        verify_entry_digest(&bundle, &bundle_digest).unwrap();

        // Injecting an extra file into the staged bundle invalidates the tree digest.
        fs::write(bundle.join("Contents/MacOS/evil.dylib"), b"pwn").unwrap();
        assert!(matches!(
            verify_entry_digest(&bundle, &bundle_digest),
            Err(UpdateError::Integrity(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_and_permissive_staging_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join(".arxiph-update");
        fs::create_dir_all(&staging).unwrap();
        restrict_staging_dir(&staging).unwrap();
        verify_staging_dir(&staging).unwrap();

        fs::set_permissions(&staging, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            verify_staging_dir(&staging),
            Err(UpdateError::Integrity(_))
        ));
    }
}
