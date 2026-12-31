// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Apple Keychain access-group sharing configuration (Seam W2-S2).
//!
//! Shared between the main macOS/iOS app (`KeychainSharingRole::Owner`) and AutoFill /
//! Credential Provider extensions (`KeychainSharingRole::Reader`).

use privatebase::{
    AppleKeychainSharing, KeychainAccessGroup, KeychainSharingRole, apple_keychain_sharing,
    configure_apple_keychain_sharing,
};

use crate::unlock::UnlockError;

/// Canonical macOS/iOS App Group identifier shared with CiphArx app extensions.
pub const MACOS_APP_GROUP_ID: &str = "group.com.cipharx";

/// Canonical CiphArx Apple Keychain Access Group suffix (full entitlement:
/// `$(AppIdentifierPrefix)com.cipharx.shared`).
pub const APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX: &str = "com.cipharx.shared";

/// Configure the process-wide Apple Keychain access group for Private Base before opening any
/// database.
///
/// Validates `access_group` via [`KeychainAccessGroup::new`] (rejecting empty strings,
/// whitespace, wildcards, and unexpanded Xcode placeholders such as `$(AppIdentifierPrefix)`)
/// and delegates directly to [`privatebase::configure_apple_keychain_sharing`].
///
/// Returns an [`UnlockError::PrivateBase`] error on non-Apple targets or if called after a
/// database has already been opened with a different configuration.
pub fn configure_apple_keychain_group(
    access_group: &str,
    role: KeychainSharingRole,
) -> Result<(), UnlockError> {
    let group = KeychainAccessGroup::new(access_group)
        .map_err(|err| UnlockError::from_privatebase(privatebase::Error::from(err)))?;
    let sharing = match role {
        KeychainSharingRole::Owner => AppleKeychainSharing::owner(group),
        KeychainSharingRole::Reader => AppleKeychainSharing::reader(group),
    };
    configure_apple_keychain_sharing(sharing)
        .map_err(|err| UnlockError::from_privatebase(privatebase::Error::from(err)))
}

/// Return the currently active Apple Keychain sharing configuration without freezing the global
/// state, or `None` if unset.
///
/// Mirrors Private Base commit `9b335402` (`ffi-bindings` UniFFI getter renamed to
/// `current_apple_keychain_sharing()` to avoid Go binding collisions with the
/// `AppleKeychainSharing` record name), while delegating to the unchanged Rust symbol
/// [`privatebase::apple_keychain_sharing`].
#[must_use]
pub fn current_apple_keychain_sharing() -> Option<AppleKeychainSharing> {
    apple_keychain_sharing()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_suffix_matches_contract_literal() {
        assert_eq!(APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX, "com.cipharx.shared");
        assert_eq!(MACOS_APP_GROUP_ID, "group.com.cipharx");
    }

    #[test]
    fn rejects_invalid_and_unexpanded_access_groups() {
        for invalid in [
            "",
            "nodot",
            ".leading.dot",
            "trailing.dot.",
            "double..dot",
            "$(AppIdentifierPrefix)com.cipharx.shared",
            "8H548FVL95.com.cipharx shared",
        ] {
            let err = configure_apple_keychain_group(invalid, KeychainSharingRole::Owner)
                .expect_err("invalid access group must be rejected");
            assert_eq!(err.privatebase_code(), Some(1000));
        }
    }

    #[cfg(not(target_vendor = "apple"))]
    #[test]
    fn non_apple_targets_report_unsupported_cleanly() {
        let err = configure_apple_keychain_group(
            "8H548FVL95.com.cipharx.shared",
            KeychainSharingRole::Reader,
        )
        .expect_err("non-Apple platform must refuse Apple keychain sharing");
        assert_eq!(err.privatebase_code(), Some(1000));
    }
}
