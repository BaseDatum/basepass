// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Top-level UniFFI functions for crate version reporting, Apple Keychain Access Group
//! sharing (`group.io.basepass.vault` / `io.basepass.shared`), and platform recovery key
//! store registration.

// UniFFI 0.31 `#[derive(uniffi::Enum)]` and `#[uniffi::export]` expand to sibling
// `unsafe impl FfiConverter` and `unsafe extern "C" fn` items; this module contains zero
// handwritten `unsafe` code.
#![allow(unsafe_code)]

use std::sync::Arc;

use privatebase::KeychainSharingRole;

use crate::adapters::{ForeignPlatformKeyStore, set_registered_platform_key_store};
use crate::callbacks::FfiPlatformKeyStore;
use crate::error::FfiError;

/// Canonical Apple App Group identifier shared by the main app and AutoFill extensions.
pub use basepass_platform::keychain::MACOS_APP_GROUP_ID as APPLE_APP_GROUP_ID;

/// Canonical Apple Keychain Access Group suffix (`$(AppIdentifierPrefix)io.basepass.shared`).
pub use basepass_platform::keychain::APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX;

/// Role a process assumes when sharing Apple Keychain items through a named access group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiKeychainSharingRole {
    /// Main application process: creates, writes, migrates, and deletes shared Keychain items.
    Owner,
    /// Read-only extension process (e.g., iOS AutoFill): reads shared items and never writes.
    Reader,
}

impl From<FfiKeychainSharingRole> for KeychainSharingRole {
    fn from(role: FfiKeychainSharingRole) -> Self {
        match role {
            FfiKeychainSharingRole::Owner => Self::Owner,
            FfiKeychainSharingRole::Reader => Self::Reader,
        }
    }
}

/// Return the compiled `basepass-ffi` crate version string for host binding diagnostics.
#[uniffi::export]
#[must_use]
pub fn basepass_ffi_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Configure process-wide Apple Keychain access group sharing before opening any vault.
///
/// Must be called once at process startup in both the main Apple app
/// ([`FfiKeychainSharingRole::Owner`]) and any AutoFill/Credential Provider extension
/// ([`FfiKeychainSharingRole::Reader`]) with the resolved Team ID prefix
/// (for example `"ABCDE12345.io.basepass.shared"`).
///
/// Returns [`FfiError::Platform`] on invalid/unexpanded access group strings, conflicting
/// reconfiguration, or non-Apple platforms.
#[uniffi::export]
pub fn configure_apple_keychain_sharing(
    access_group: String,
    role: FfiKeychainSharingRole,
) -> Result<(), FfiError> {
    let trimmed = access_group.trim();
    if trimmed.is_empty() || trimmed.contains("$(") {
        return Err(FfiError::Platform {
            detail: "Apple Keychain access group must be a non-empty resolved identifier (without unexpanded $(...) Xcode variables)".to_owned(),
        });
    }
    basepass_platform::keychain::configure_apple_keychain_group(trimmed, role.into()).map_err(
        |err| FfiError::Platform {
            detail: err.to_string(),
        },
    )
}

/// Register (or clear with `None`) the host OS end-to-end encrypted platform recovery key
/// store (iOS iCloud Keychain or Android Block Store) used when opening mobile vaults.
#[uniffi::export]
pub fn register_platform_key_store(store: Option<Box<dyn FfiPlatformKeyStore>>) {
    let adapted = store.map(|s| {
        Arc::new(ForeignPlatformKeyStore::new(s)) as Arc<dyn privatebase::PlatformKeyStore>
    });
    set_registered_platform_key_store(adapted);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_cargo_pkg_version() {
        assert_eq!(basepass_ffi_version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn rejects_empty_and_unexpanded_apple_access_group() {
        let empty_err =
            configure_apple_keychain_sharing("   ".to_owned(), FfiKeychainSharingRole::Owner)
                .expect_err("empty access group must fail");
        assert!(matches!(empty_err, FfiError::Platform { .. }));

        let xcconfig_err = configure_apple_keychain_sharing(
            "$(AppIdentifierPrefix)io.basepass.shared".to_owned(),
            FfiKeychainSharingRole::Reader,
        )
        .expect_err("unexpanded Xcode variable must fail");
        assert!(matches!(xcconfig_err, FfiError::Platform { .. }));
    }

    #[cfg(not(target_vendor = "apple"))]
    #[test]
    fn non_apple_targets_reject_apple_keychain_sharing() {
        let err = configure_apple_keychain_sharing(
            "ABCDE12345.io.basepass.shared".to_owned(),
            FfiKeychainSharingRole::Reader,
        )
        .expect_err("non-Apple targets must refuse Apple Keychain sharing");
        assert!(matches!(
            err,
            FfiError::Platform { .. } | FfiError::Internal { .. }
        ));
    }
}
