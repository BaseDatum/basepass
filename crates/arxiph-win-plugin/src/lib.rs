// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Windows 11 WebAuthn passkey plugin authenticator host for Arxiph.
//!
//! Bridges Microsoft's Windows 11 24H2+ third-party passkey plugin model
//! (`IPluginAuthenticator` COM server + dynamic `webauthn.dll` plugin registration) to
//! the unlocked Arxiph desktop application over authenticated post-quantum local IPC
//! (`arxiph-ipc` X-Wing `X25519 + ML-KEM-768` + `XChaCha20-Poly1305`).
//!
//! ## Architecture & Safety
//! - Pure-Rust CTAP2 CBOR translation ([`ctap`]), request orchestration & cancellation
//!   ([`handler`]), and local IPC transport bridging ([`ipc_bridge`]) compile on all
//!   platforms with **zero `unsafe` code**.
//! - All Win32 / COM FFI (`#[cfg(windows)]`) lives strictly inside [`webauthn_dll`] and
//!   [`com_server`] with narrow `#[allow(unsafe_code)]` blocks and explicit `// SAFETY:`
//!   invariants.
//! - The plugin never reads Arxiph vault SQLite files directly; every passkey creation
//!   and assertion requires a paired, unlocked Arxiph desktop session and explicit owner
//!   approval.

#![deny(unsafe_code)]

pub mod ctap;
pub mod handler;
pub mod ipc_bridge;
pub mod signature;

#[cfg(windows)]
pub mod com_server;
#[cfg(windows)]
pub mod webauthn_dll;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use ctap::{
    MAX_CTAP_CBOR_DEPTH, decode_ctap_get_assertion_to_ipc, decode_ctap_make_credential_to_ipc,
    encode_authenticator_get_info_cbor, encode_ipc_passkey_assertion_to_ctap,
    encode_ipc_passkey_created_to_ctap, extract_origin_from_ctap_get_assertion,
    extract_origin_from_ctap_make_credential, map_ipc_error_code,
};
pub use handler::{
    AddAuthenticatorConfig, CredentialMetadataEntry, FailClosedSignatureVerifier,
    PluginAuthenticatorHandler, PluginOperationRequest, PluginOperationResponse,
    RequestSignatureVerifier, RequireNonEmptySignatureVerifier, validate_uv_hwnd_non_null,
};
pub use ipc_bridge::IpcDesktopPasskeyBridge;

/// Canonical Arxiph Windows 11 Passkey Plugin COM CLSID (matches `platforms/windows/AppxManifest.xml`).
pub const ARXIPH_PLUGIN_CLSID_STR: &str = "6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04";

/// Canonical Microsoft `IPluginAuthenticator` COM Interface ID (`pluginauthenticator.h`).
pub const IID_IPLUGIN_AUTHENTICATOR_STR: &str = "d26bcf6f-b54c-43ff-9f06-d5bf148625f7";

/// Canonical Arxiph Windows Passkey Plugin AAGUID (16 bytes, non-zero, RFC 4122 v4).
pub const ARXIPH_WIN_PLUGIN_AAGUID: [u8; 16] = [
    0x6e, 0x8b, 0x9c, 0x42, 0x4f, 0x1a, 0x4b, 0x7d, 0x9a, 0x2e, 0x3c, 0x5d, 0x7e, 0x9f, 0x1b, 0x04,
];

/// Pairing credentials filename under `<config_dir>/arxiph/` via `PairedCredentialFile`.
pub const WIN_PLUGIN_PAIRING_FILENAME: &str = "win-plugin-ipc-pairing.json";

/// Display name registered with Windows Settings -> Accounts -> Passkeys -> Advanced options.
pub const ARXIPH_PLUGIN_DISPLAY_NAME: &str = "Arxiph";

/// Default human-readable client label displayed in the Arxiph desktop pairing modal.
pub const ARXIPH_WIN_PLUGIN_CLIENT_LABEL: &str = "Arxiph Windows Passkey Plugin";

/// Relying Party ID associated with the Arxiph Windows Passkey Plugin registration.
pub const ARXIPH_PLUGIN_RP_ID: &str = "arxiph.com";

/// Maximum CTAP2 CBOR payload size accepted from the OS broker (64 KiB DoS guard).
pub const MAX_CTAP_CBOR_BYTES: usize = 64 * 1024;

/// Lock status reported by `IPluginAuthenticator::GetLockStatus`.
///
/// Discriminants match Microsoft's `PLUGIN_LOCK_STATUS` enum in `pluginauthenticator.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum PluginLockStatus {
    /// Desktop vault is locked, unreachable, or unpaired (fail-closed default).
    Locked = 0,
    /// Desktop vault is paired and unlocked with at least one open vault.
    Unlocked = 1,
}

/// Enablement state reported by `WebAuthNPluginGetAuthenticatorState`.
///
/// Discriminants match Microsoft's `PLUGIN_AUTHENTICATOR_STATE` enum in `webauthnplugin.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum PluginAuthenticatorState {
    /// Plugin is registered or unknown, but currently disabled in Windows Passkey settings.
    Disabled = 0,
    /// Plugin is enabled by the user in Windows Settings -> Accounts -> Passkeys.
    Enabled = 1,
}

/// Errors returned by the Windows 11 WebAuthn passkey plugin host.
///
/// Preserves existing [`WinPluginError::UnsupportedPlatform`] variant!
#[derive(Debug, Error)]
pub enum WinPluginError {
    #[error("Windows WebAuthn passkey plugin is unavailable on this platform")]
    UnsupportedPlatform,
    #[error("Windows 11 24H2+ webauthn.dll plugin API is unavailable on this OS build")]
    UnsupportedWindowsBuild,
    #[error("Windows COM / Win32 call failed (HRESULT 0x{hresult:08x}): {detail}")]
    Win32 { hresult: u32, detail: String },
    #[error("invalid CTAP2 CBOR plugin payload: {0}")]
    InvalidCbor(String),
    #[error("Windows plugin request signature verification failed: {0}")]
    InvalidRequestSignature(String),
    #[error("Windows Hello user verification failed or missing window handle: {0}")]
    UserVerificationFailed(String),
    #[error("Arxiph desktop vault is locked or unpaired: {0}")]
    VaultUnavailable(String),
    #[error("passkey operation cancelled or denied by user")]
    UserCancelled,
    #[error("local IPC bridge error: {0}")]
    Ipc(String),
}

/// Report whether the current compilation target supports the Windows 11 passkey plugin.
#[must_use]
pub const fn is_supported_target() -> bool {
    cfg!(target_os = "windows")
}

/// Async bridge trait abstracting `arxiph-ipc` transport so [`PluginAuthenticatorHandler`]
/// is 100% unit-testable on macOS/Linux without a Windows COM runtime.
#[async_trait::async_trait]
pub trait DesktopPasskeyBridge: Send + Sync {
    async fn status(&self) -> Result<PluginLockStatus, WinPluginError>;
    async fn make_credential(
        &self,
        req: arxiph_ipc::IpcRequest,
    ) -> Result<arxiph_ipc::IpcResponse, WinPluginError>;
    async fn get_assertion(
        &self,
        req: arxiph_ipc::IpcRequest,
    ) -> Result<arxiph_ipc::IpcResponse, WinPluginError>;
}

/// Register the Arxiph passkey authenticator plugin with Windows 11 `webauthn.dll`.
///
/// Returns the DER-encoded SPKI operation-signing public key (`pbOpSigningPubKey`)
/// returned by Windows on success, or [`WinPluginError::UnsupportedPlatform`] on
/// non-Windows targets.
pub fn register_plugin_authenticator(
    config: &AddAuthenticatorConfig,
) -> Result<Vec<u8>, WinPluginError> {
    #[cfg(windows)]
    {
        let lib = webauthn_dll::WebAuthnPluginLibrary::load()?;
        lib.add_authenticator(config)
    }
    #[cfg(not(windows))]
    {
        let _ = config;
        Err(WinPluginError::UnsupportedPlatform)
    }
}

/// Unregister the Arxiph passkey authenticator plugin from Windows 11 `webauthn.dll`.
pub fn unregister_plugin_authenticator() -> Result<(), WinPluginError> {
    #[cfg(windows)]
    {
        let lib = webauthn_dll::WebAuthnPluginLibrary::load()?;
        lib.remove_authenticator(com_server::CLSID_ARXIPH_PLUGIN)
    }
    #[cfg(not(windows))]
    {
        Err(WinPluginError::UnsupportedPlatform)
    }
}

/// Query whether the Arxiph passkey plugin is enabled in Windows Settings.
pub fn query_plugin_authenticator_state() -> Result<PluginAuthenticatorState, WinPluginError> {
    #[cfg(windows)]
    {
        let lib = webauthn_dll::WebAuthnPluginLibrary::load()?;
        lib.get_authenticator_state(com_server::CLSID_ARXIPH_PLUGIN)
    }
    #[cfg(not(windows))]
    {
        Err(WinPluginError::UnsupportedPlatform)
    }
}
