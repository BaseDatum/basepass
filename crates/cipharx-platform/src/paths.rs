// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform default vault path resolution (`G20`, Seam §4.6).
//!
//! Desktop targets resolve `<data_local_dir>/cipharx/personal.db`. Mobile targets (`ios`,
//! `android`) refuse any relative `"personal.db"` fallback and require the host app to pass an
//! explicit container directory (Apple App Group container or Android `filesDir`).

use std::path::{Path, PathBuf};

/// Subdirectory under the OS local data directory holding CiphArx vault files on desktop.
pub const DEFAULT_VAULT_DIR_NAME: &str = "cipharx";

/// Default encrypted SQLite vault filename inside the resolved vault directory.
pub const DEFAULT_VAULT_FILENAME: &str = "personal.db";

/// Resolve the default CiphArx vault SQLite file path.
///
/// - When `explicit_container` is `Some(dir)`, validates that `dir` is non-empty and returns
///   `dir.join("personal.db")` (or `dir` itself if it already names a `.db` file).
/// - On `ios` and `android`, returns `Err` whenever `explicit_container` is `None` rather than
///   silently falling back to a relative `"personal.db"` path in an unwritable working directory.
/// - On desktop targets (macOS, Linux, Windows), resolves `<data_local_dir>/cipharx/personal.db`.
pub fn resolve_default_vault_path(explicit_container: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(container) = explicit_container {
        if container.as_os_str().is_empty() {
            return Err("explicit vault container path must not be empty".to_owned());
        }
        if container
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("db"))
        {
            return Ok(container.to_path_buf());
        }
        return Ok(container.join(DEFAULT_VAULT_FILENAME));
    }

    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        Err(
            "explicit app container directory is required on iOS and Android; refusing relative personal.db fallback"
                .to_owned(),
        )
    }

    #[cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))]
    {
        let base = dirs::data_local_dir().ok_or_else(|| {
            "cannot resolve OS local data directory for CiphArx vault; specify an explicit vault path"
                .to_owned()
        })?;
        Ok(base
            .join(DEFAULT_VAULT_DIR_NAME)
            .join(DEFAULT_VAULT_FILENAME))
    }

    #[cfg(not(any(windows, unix)))]
    {
        Err(
            "default vault path is unsupported on this target; specify an explicit container path"
                .to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_container_directory_appends_personal_db() {
        let dir = Path::new("/var/mobile/Containers/Shared/AppGroup/cipharx");
        let resolved = resolve_default_vault_path(Some(dir)).expect("explicit container resolves");
        assert_eq!(resolved, dir.join(DEFAULT_VAULT_FILENAME));
    }

    #[test]
    fn explicit_db_file_path_is_preserved() {
        let file = Path::new("/tmp/cipharx-test/custom-vault.db");
        let resolved = resolve_default_vault_path(Some(file)).expect("explicit db file resolves");
        assert_eq!(resolved, file);
    }

    #[test]
    fn empty_explicit_container_is_rejected() {
        let err =
            resolve_default_vault_path(Some(Path::new(""))).expect_err("empty container must fail");
        assert!(err.contains("must not be empty"));
    }

    #[cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))]
    #[test]
    fn desktop_default_path_ends_with_cipharx_personal_db() {
        if let Ok(resolved) = resolve_default_vault_path(None) {
            assert_eq!(
                resolved.file_name().and_then(|n| n.to_str()),
                Some(DEFAULT_VAULT_FILENAME)
            );
            assert_eq!(
                resolved
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str()),
                Some(DEFAULT_VAULT_DIR_NAME)
            );
            assert!(resolved.is_absolute());
        }
    }
}
