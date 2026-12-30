// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! One-time on-disk data directory migration from legacy `BasePass` / `basepass` paths to
//! canonical lowercase `cipharx` paths.
//!
//! Invoked once on default personal vault resolution (both desktop app startup and `cx` CLI).
//! Never overwrites an existing CiphArx vault, refuses symlinks fail-closed, preserves SQLite
//! WAL/SHM sidecar files, and enforces owner-only permissions (`0700` dir / `0600` file) on Unix.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Default personal vault SQLite database filename.
pub const PERSONAL_DB_FILENAME: &str = "personal.db";

/// Canonical lowercase CiphArx data / config directory name across all desktop platforms.
pub const CIPHARX_DATA_DIR: &str = "cipharx";

/// Canonical CiphArx data directory name on Linux / XDG Unix systems (alias of [`CIPHARX_DATA_DIR`]).
pub const CIPHARX_DATA_DIR_LOWER: &str = CIPHARX_DATA_DIR;

/// Legacy pre-rename BasePass data directory name on macOS and Windows (intentional migration hit).
pub const LEGACY_BASEPASS_DATA_DIR_TITLE: &str = "BasePass";

/// Legacy pre-rename basepass data directory name on Linux / XDG Unix systems (intentional migration hit).
pub const LEGACY_BASEPASS_DATA_DIR_LOWER: &str = "basepass";

/// Outcome of checking and optionally executing the one-time legacy BasePass -> CiphArx vault migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultMigrationOutcome {
    /// No legacy vault existed at the old path; nothing to migrate.
    NotNeeded,
    /// A CiphArx vault already exists at `target`; legacy path left untouched.
    SkippedTargetExists { target: PathBuf },
    /// Legacy or target path failed safety checks (e.g. symlink or non-regular file).
    SkippedUnsafePath { reason: &'static str },
    /// Legacy vault (and any SQLite `-wal`/`-shm` companion files) migrated cleanly to `to`.
    Migrated {
        from: PathBuf,
        to: PathBuf,
        files_moved: usize,
    },
}

/// Resolve the OS default `(new_cipharx_db, legacy_basepass_db)` path pair without performing I/O.
#[must_use]
pub fn default_personal_vault_paths() -> (PathBuf, PathBuf) {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let base = PathBuf::from(home)
                .join("Library")
                .join("Application Support");
            return (
                base.join(CIPHARX_DATA_DIR).join(PERSONAL_DB_FILENAME),
                base.join(LEGACY_BASEPASS_DATA_DIR_TITLE)
                    .join(PERSONAL_DB_FILENAME),
            );
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let base = PathBuf::from(local);
            return (
                base.join(CIPHARX_DATA_DIR).join(PERSONAL_DB_FILENAME),
                base.join(LEGACY_BASEPASS_DATA_DIR_TITLE)
                    .join(PERSONAL_DB_FILENAME),
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            let base = PathBuf::from(xdg);
            return (
                base.join(CIPHARX_DATA_DIR).join(PERSONAL_DB_FILENAME),
                base.join(LEGACY_BASEPASS_DATA_DIR_LOWER)
                    .join(PERSONAL_DB_FILENAME),
            );
        }
        if let Some(home) = std::env::var_os("HOME") {
            let base = PathBuf::from(home).join(".local").join("share");
            return (
                base.join(CIPHARX_DATA_DIR).join(PERSONAL_DB_FILENAME),
                base.join(LEGACY_BASEPASS_DATA_DIR_LOWER)
                    .join(PERSONAL_DB_FILENAME),
            );
        }
    }

    let fallback = PathBuf::from(PERSONAL_DB_FILENAME);
    (fallback.clone(), fallback)
}

/// Resolve the default personal CiphArx vault path, executing a one-time migration from the legacy
/// BasePass / basepass data directory if a vault exists there and no CiphArx vault exists yet.
#[must_use]
pub fn default_personal_vault_path_with_migration() -> PathBuf {
    let (new_db, legacy_db) = default_personal_vault_paths();
    if new_db != legacy_db {
        let outcome = migrate_legacy_vault_if_needed(&new_db, &legacy_db);
        if matches!(outcome, Ok(VaultMigrationOutcome::NotNeeded))
            && let Some(base) = new_db.parent().and_then(Path::parent)
        {
            let alt_legacy = base
                .join(LEGACY_BASEPASS_DATA_DIR_LOWER)
                .join(PERSONAL_DB_FILENAME);
            if alt_legacy != legacy_db {
                let _ = migrate_legacy_vault_if_needed(&new_db, &alt_legacy);
            }
        }
    }
    new_db
}

/// Perform a safe one-time migration of a personal vault database (and any SQLite `-wal` / `-shm`
/// companion files) from `legacy_db` to `new_db`.
///
/// Guarantees:
/// - Never overwrites an existing file at `new_db`.
/// - Refuses symlinks on either source or destination files/directories.
/// - Creates `new_db`'s parent directory with `0700` permissions on Unix and sets `0600` on
///   migrated vault files.
/// - Falls back to copy + sync + rename + remove if source and destination span filesystems.
pub fn migrate_legacy_vault_if_needed(
    new_db: &Path,
    legacy_db: &Path,
) -> io::Result<VaultMigrationOutcome> {
    if new_db == legacy_db {
        return Ok(VaultMigrationOutcome::NotNeeded);
    }

    // Never clobber an existing CiphArx vault.
    match fs::symlink_metadata(new_db) {
        Ok(_) => {
            return Ok(VaultMigrationOutcome::SkippedTargetExists {
                target: new_db.to_path_buf(),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    // Check whether a legacy BasePass vault exists.
    let legacy_meta = match fs::symlink_metadata(legacy_db) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(VaultMigrationOutcome::NotNeeded);
        }
        Err(err) => return Err(err),
    };

    if legacy_meta.file_type().is_symlink() || !legacy_meta.is_file() {
        return Ok(VaultMigrationOutcome::SkippedUnsafePath {
            reason: "legacy vault path is a symlink or not a regular file",
        });
    }

    if let Some(legacy_parent) = legacy_db.parent()
        && let Ok(parent_meta) = fs::symlink_metadata(legacy_parent)
        && parent_meta.file_type().is_symlink()
    {
        return Ok(VaultMigrationOutcome::SkippedUnsafePath {
            reason: "legacy vault directory is a symlink",
        });
    }

    let Some(new_parent) = new_db.parent() else {
        return Ok(VaultMigrationOutcome::SkippedUnsafePath {
            reason: "destination vault path has no parent directory",
        });
    };

    if let Ok(dest_parent_meta) = fs::symlink_metadata(new_parent) {
        if dest_parent_meta.file_type().is_symlink() || !dest_parent_meta.is_dir() {
            return Ok(VaultMigrationOutcome::SkippedUnsafePath {
                reason: "destination vault directory is a symlink or not a directory",
            });
        }
    } else {
        create_owner_only_dir(new_parent)?;
    }

    let mut files_moved = 0usize;
    move_regular_file(legacy_db, new_db)?;
    files_moved += 1;

    // Move SQLite WAL / SHM sidecar files if present so uncommitted WAL frames are never lost.
    for suffix in ["-wal", "-shm"] {
        let src_sidecar = append_suffix(legacy_db, suffix);
        let dst_sidecar = append_suffix(new_db, suffix);
        if let Ok(meta) = fs::symlink_metadata(&src_sidecar)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && fs::symlink_metadata(&dst_sidecar).is_err()
        {
            move_regular_file(&src_sidecar, &dst_sidecar)?;
            files_moved += 1;
        }
    }

    Ok(VaultMigrationOutcome::Migrated {
        from: legacy_db.to_path_buf(),
        to: new_db.to_path_buf(),
        files_moved,
    })
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn create_owner_only_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn move_regular_file(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => {}
        Err(_) => {
            // Cross-device or Windows locked-parent fallback: copy to sibling tmp, sync, rename, remove.
            let tmp = append_suffix(dst, ".migrating");
            fs::copy(src, &tmp)?;
            let file = fs::File::open(&tmp)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, dst)?;
            let _ = fs::remove_file(src);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_legacy_vault_and_sqlite_sidecars_once() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_dir = dir.path().join("BasePass");
        let new_dir = dir.path().join("cipharx");
        fs::create_dir_all(&legacy_dir).unwrap();

        let legacy_db = legacy_dir.join(PERSONAL_DB_FILENAME);
        let legacy_wal = append_suffix(&legacy_db, "-wal");
        let legacy_shm = append_suffix(&legacy_db, "-shm");
        fs::write(&legacy_db, b"encrypted-vault-bytes").unwrap();
        fs::write(&legacy_wal, b"wal-frame-bytes").unwrap();
        fs::write(&legacy_shm, b"shm-bytes").unwrap();

        let new_db = new_dir.join(PERSONAL_DB_FILENAME);
        let outcome = migrate_legacy_vault_if_needed(&new_db, &legacy_db).unwrap();
        assert_eq!(
            outcome,
            VaultMigrationOutcome::Migrated {
                from: legacy_db.clone(),
                to: new_db.clone(),
                files_moved: 3,
            }
        );

        assert_eq!(fs::read(&new_db).unwrap(), b"encrypted-vault-bytes");
        assert_eq!(
            fs::read(append_suffix(&new_db, "-wal")).unwrap(),
            b"wal-frame-bytes"
        );
        assert_eq!(
            fs::read(append_suffix(&new_db, "-shm")).unwrap(),
            b"shm-bytes"
        );
        assert!(!legacy_db.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = fs::metadata(&new_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&new_db).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Running a second time is a no-op because the target vault now exists.
        let second = migrate_legacy_vault_if_needed(&new_db, &legacy_db).unwrap();
        assert_eq!(
            second,
            VaultMigrationOutcome::SkippedTargetExists { target: new_db }
        );
    }

    #[test]
    fn never_overwrites_existing_cipharx_vault() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_dir = dir.path().join("BasePass");
        let new_dir = dir.path().join("cipharx");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::create_dir_all(&new_dir).unwrap();

        let legacy_db = legacy_dir.join(PERSONAL_DB_FILENAME);
        let new_db = new_dir.join(PERSONAL_DB_FILENAME);
        fs::write(&legacy_db, b"old-legacy-vault").unwrap();
        fs::write(&new_db, b"fresh-cipharx-vault").unwrap();

        let outcome = migrate_legacy_vault_if_needed(&new_db, &legacy_db).unwrap();
        assert_eq!(
            outcome,
            VaultMigrationOutcome::SkippedTargetExists {
                target: new_db.clone()
            }
        );
        assert_eq!(fs::read(&new_db).unwrap(), b"fresh-cipharx-vault");
        assert_eq!(fs::read(&legacy_db).unwrap(), b"old-legacy-vault");
    }

    #[test]
    fn returns_not_needed_when_neither_vault_exists() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_db = dir.path().join("BasePass").join(PERSONAL_DB_FILENAME);
        let new_db = dir.path().join("cipharx").join(PERSONAL_DB_FILENAME);

        let outcome = migrate_legacy_vault_if_needed(&new_db, &legacy_db).unwrap();
        assert_eq!(outcome, VaultMigrationOutcome::NotNeeded);
        assert!(!new_db.exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_legacy_symlink_fail_closed() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let legacy_dir = dir.path().join("BasePass");
        let new_dir = dir.path().join("cipharx");
        fs::create_dir_all(&legacy_dir).unwrap();

        let decoy = dir.path().join("decoy.db");
        fs::write(&decoy, b"decoy").unwrap();

        let legacy_db = legacy_dir.join(PERSONAL_DB_FILENAME);
        symlink(&decoy, &legacy_db).unwrap();

        let new_db = new_dir.join(PERSONAL_DB_FILENAME);
        let outcome = migrate_legacy_vault_if_needed(&new_db, &legacy_db).unwrap();
        assert!(matches!(
            outcome,
            VaultMigrationOutcome::SkippedUnsafePath { .. }
        ));
        assert!(!new_db.exists());
    }
}
