// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Operating-system integration layer for Arxiph.
//!
//! Provides platform-specific hooks for:
//! - Multi-method vault unlock (Master Password Argon2id profiles, Touch ID / Windows Hello /
//!   FIDO2 `hmac-secret` PRF via `privatebase-native`, M22 double-ceremony and sole-factor rules,
//!   and headless Linux fallback) ([`unlock`]),
//! - Private Base Recovery Kit onboarding, 3-word confirmation, offline lock reset, and 72-hour
//!   delayed device removal ([`recovery`]),
//! - Process memory-dump and debugger-attachment hardening ([`hardening`]),
//! - Apple Keychain access-group sharing configuration ([`keychain`]), and
//! - Authenticated local IPC transport ([`ipc`]).

#![deny(unsafe_code)]

pub mod fs_swap;
pub mod hardening;
#[cfg(feature = "ipc")]
pub mod ipc;
pub mod keychain;
pub mod paths;
pub mod recovery;
pub mod unlock;

pub use paths::resolve_default_vault_path;

use std::path::PathBuf;

use thiserror::Error;

/// Default personal vault SQLite database filename.
pub const PERSONAL_DB_FILENAME: &str = "personal.db";

/// Canonical lowercase Arxiph data / config directory name across all desktop platforms.
pub const ARXIPH_DATA_DIR: &str = "arxiph";

/// Resolve the OS default personal Arxiph vault database path without performing I/O.
#[must_use]
pub fn default_personal_vault_path() -> PathBuf {
    let override_dir = std::env::var_os("ARXIPH_DATA_DIR");
    default_personal_vault_path_with_override(override_dir.as_deref())
}

fn default_personal_vault_path_with_override(override_dir: Option<&std::ffi::OsStr>) -> PathBuf {
    if let Some(dir) = override_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join(PERSONAL_DB_FILENAME);
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(ARXIPH_DATA_DIR)
                .join(PERSONAL_DB_FILENAME);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join(ARXIPH_DATA_DIR)
                .join(PERSONAL_DB_FILENAME);
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg)
                .join(ARXIPH_DATA_DIR)
                .join(PERSONAL_DB_FILENAME);
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(ARXIPH_DATA_DIR)
                .join(PERSONAL_DB_FILENAME);
        }
    }

    PathBuf::from(PERSONAL_DB_FILENAME)
}

/// Target operating system family detected at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformKind {
    MacOs,
    Ios,
    Windows,
    Linux,
    Android,
    Other,
}

/// Errors reported by OS keychain, biometric, or autofill integrations.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Capability is not supported on the current operating system or build.
    #[error("platform capability unavailable: {0}")]
    Unavailable(&'static str),
}

/// Return the host [`PlatformKind`] selected at compile time.
#[must_use]
pub const fn current_platform() -> PlatformKind {
    #[cfg(target_os = "macos")]
    {
        PlatformKind::MacOs
    }
    #[cfg(target_os = "ios")]
    {
        PlatformKind::Ios
    }
    #[cfg(target_os = "windows")]
    {
        PlatformKind::Windows
    }
    #[cfg(target_os = "linux")]
    {
        PlatformKind::Linux
    }
    #[cfg(target_os = "android")]
    {
        PlatformKind::Android
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "windows",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        PlatformKind::Other
    }
}

pub use device_keys;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_personal_vault_path_uses_arxiph_directory() {
        let path = default_personal_vault_path_with_override(None);
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some(PERSONAL_DB_FILENAME)
        );
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            assert_eq!(
                parent.file_name().and_then(|n| n.to_str()),
                Some(ARXIPH_DATA_DIR)
            );
        }

        let custom = default_personal_vault_path_with_override(Some(std::ffi::OsStr::new(
            "/tmp/arxiph-override-test",
        )));
        assert_eq!(
            custom,
            PathBuf::from("/tmp/arxiph-override-test").join(PERSONAL_DB_FILENAME)
        );
    }
}
