// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated local IPC wire protocol for BasePass.
//!
//! Defines versioned request/response frames exchanged between the desktop Rune app,
//! the `basepass` CLI, the browser native messaging host, the OpenSSH agent bridge,
//! and OS passkey plugins over authenticated local sockets or Windows named pipes.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current BasePass local IPC wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Errors raised while encoding, decoding, or validating IPC frames.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Serialization or deserialization of an IPC payload failed.
    #[error("IPC codec error: {0}")]
    Codec(#[from] serde_json::Error),
    /// Remote peer negotiated an incompatible wire protocol version.
    #[error("unsupported IPC protocol version: {0}")]
    UnsupportedVersion(u16),
}

/// Top-level IPC request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Check liveness and report the running app's protocol version.
    Ping,
}

/// Top-level IPC response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    /// Response to [`IpcRequest::Ping`].
    Pong { protocol_version: u16 },
}
