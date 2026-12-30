// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Operating-system integration layer for CiphArx.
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

pub mod hardening;
#[cfg(feature = "ipc")]
pub mod ipc;
pub mod keychain;
pub mod migration;
pub mod recovery;
pub mod unlock;

use thiserror::Error;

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
