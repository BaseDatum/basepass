// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Secret-free error types for Watchtower offline analysis and opt-in HIBP queries.

use thiserror::Error;

/// Errors returned by Watchtower directory loading and opt-in HIBP checks.
///
/// Error messages never contain plaintext passwords or full password hashes.
#[derive(Debug, Error)]
pub enum WatchtowerError {
    /// Transport, configuration, or non-success HTTP status error while contacting HIBP.
    #[error("hibp http error: {0}")]
    Http(String),
    /// Malformed or unexpected response payload returned by the HIBP Range API.
    #[error("hibp invalid response: {0}")]
    InvalidResponse(String),
    /// Invalid or unparseable 2FA directory JSON payload.
    #[error("invalid directory data: {0}")]
    Directory(String),
}
