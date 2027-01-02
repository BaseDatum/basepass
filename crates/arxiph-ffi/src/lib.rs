// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rune-free UniFFI 0.31 foreign-function bindings facade for iOS and Android Arxiph hosts
//! and OS autofill / passkey credential provider extensions.
//!
//! Exposes a memory-bounded (`<25 MiB` extension RSS) Rust API to Swift
//! (`ASCredentialProviderViewController`) and Kotlin (`AutofillService` and
//! `CredentialProviderService`) targets:
//! - Mobile lock/unlock (`KdfTargetProfile::MobileLowMemory`: 19 MiB, t=4, p=1 Argon2id)
//! - Foreign callback interfaces (`FfiBiometricProvider`, `FfiPasskeyAuthenticator`,
//!   `FfiPlatformKeyStore`) bridged to Private Base's core traits
//! - URI / eTLD+1 credential lookup and secret reveal
//! - RFC 6238 / RFC 4226 / Steam Guard TOTP generation
//! - WebAuthn / CTAP2 `make_credential` and `get_assertion` over `arxiph-core::passkey`
//!   (preferring post-quantum FIPS 204 ML-DSA-65 / ML-DSA-44 when advertised by the RP)
//! - Apple Keychain Access Group sharing and Android `JNI_OnLoad` / keystore init hooks

#![deny(unsafe_code)]

// UniFFI 0.31 scaffolding macro generates `pub unsafe extern "C" fn` buffer/future shims at
// crate root (emitting its own internal allow attributes); all handwritten business logic in
// `adapters` and `passkey` stays 100% safe Rust.
uniffi::setup_scaffolding!();

pub mod adapters;
#[cfg(target_os = "android")]
pub mod android_jni;
pub mod callbacks;
pub mod config;
pub mod error;
#[cfg(feature = "sync")]
pub mod hosted;
pub mod keychain;
pub mod passkey;
#[cfg(feature = "sync")]
pub mod scan;
pub mod sync;
pub mod types;
pub mod vault;

pub use adapters::{
    ForeignBiometricProvider, ForeignPasskeyAuthenticator, ForeignPlatformKeyStore,
};
pub use callbacks::{
    FfiBiometricProvider, FfiPasskeyAuthenticator, FfiPlatformKeyAvailability, FfiPlatformKeyKind,
    FfiPlatformKeyStore,
};
pub use config::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
    DEFAULT_PRIVATEBASE_REGION, ENV_LINK_HOST, FfiClientConfig, default_client_config,
    resolve_client_config,
};
pub use error::FfiError;
pub use keychain::{
    APPLE_APP_GROUP_ID, APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX, FfiAppleKeychainSharing,
    FfiKeychainSharingRole, arxiph_ffi_version, configure_apple_keychain_sharing,
    current_apple_keychain_sharing, register_platform_key_store,
};
pub use types::{
    FfiAndroidAssetLinkProof, FfiCredentialMatch, FfiCredentialSecret, FfiItemDraft,
    FfiItemSummary, FfiPasskeyAssertionAndroidNativeRequest, FfiPasskeyAssertionRequest,
    FfiPasskeyAssertionResponse, FfiPasskeyAssertionWithHashRequest,
    FfiPasskeyCreateAndroidNativeRequest, FfiPasskeyCreateRequest, FfiPasskeyCreateResponse,
    FfiPasskeyCreateWithHashRequest, FfiSaveLoginAction, FfiSaveLoginResult, FfiSyncStatus,
    FfiSyncWindowReport, FfiTotpCode, FfiWakeConfig,
};
pub use vault::{FfiVaultHandle, has_pending_save_sealing_key, queue_sealed_login_save};
