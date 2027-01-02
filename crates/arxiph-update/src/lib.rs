// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph desktop self-updater, fed only by GitHub Releases.
//!
//! 1. [`manifest`]: fetch `latest.json` from
//!    `https://github.com/BaseDatum/arxiph/releases/latest/download/latest.json` (or
//!    `$ARXIPH_UPDATE_URL`, tests only, never falling back to production) and accept it only
//!    when both its minisign (Ed25519) and ML-DSA-65 signatures verify ([`verify`]); refuse
//!    versions that are not strictly newer.
//! 2. [`download`]: stream this platform's payload to a temp file with progress, connect and
//!    idle-read timeouts and retries, then check size, SHA-256, SHA-512 and both payload
//!    signatures.
//! 3. [`install`]: unpack beside the install (macOS: also codesign + Gatekeeper check), and at
//!    "Restart to update" swap it in atomically and relaunch.
//!
//! [`updater::Updater`] runs all of it on its own thread and publishes an [`updater::UpdateStatus`]
//! for the UI. Every step logs through `tracing` (target `arxiph_update`) into the app log.

#![forbid(unsafe_code)]

pub mod download;
pub mod install;
pub mod manifest;
mod staged_integrity;
pub mod updater;
pub mod verify;

/// Why an update step failed.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("network error: {0}")]
    Network(String),
    #[error("download stalled: {0}")]
    Stalled(String),
    #[error("HTTP {status} from {url}")]
    Http { status: u16, url: String },
    #[error("invalid update manifest: {0}")]
    Manifest(String),
    #[error("signature check failed: {0}")]
    Signature(String),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("install failed: {0}")]
    Install(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
}

impl UpdateError {
    /// Worth retrying the same request (network trouble, not a bad or tampered response).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Network(_) | Self::Stalled(_) => true,
            Self::Http { status, .. } => *status == 408 || *status == 429 || *status >= 500,
            _ => false,
        }
    }
}
