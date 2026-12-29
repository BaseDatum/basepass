// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Windows 11 WebAuthn passkey plugin integration boundary for BasePass.
//!
//! Reserves the crate that hosts the Windows 11 `WebAuthNPluginAddAuthenticator` COM
//! server bundled inside the MSIX package, forwarding passkey registration and assertion
//! ceremonies to the unlocked BasePass desktop app over `basepass-ipc`.

use thiserror::Error;

/// Errors returned by the Windows WebAuthn passkey plugin host.
#[derive(Debug, Error)]
pub enum WinPluginError {
    /// The Windows passkey plugin API is only available on Windows 11 builds.
    #[error("Windows WebAuthn passkey plugin is unavailable on this platform")]
    UnsupportedPlatform,
}

/// Report whether the current compilation target supports the Windows 11 passkey plugin.
#[must_use]
pub const fn is_supported_target() -> bool {
    cfg!(target_os = "windows")
}
