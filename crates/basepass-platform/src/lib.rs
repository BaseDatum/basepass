// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Operating-system integration layer for BasePass.
//!
//! Provides platform-specific hooks for hardware-backed OS keychains, biometric unlock
//! gates (Touch ID / Face ID, Windows Hello, Android BiometricPrompt, and honest Linux
//! session fallback), process memory-dump hardening, authenticated local IPC transport
//! ([`ipc`]), and native autofill/passkey bridges aligned with Private Base's
//! `device-keys` traits.

#![deny(unsafe_code)]

pub mod ipc;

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
