// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Browser WebExtension native messaging host for CiphArx.
//!
//! Bridges browser extension processes (Chrome, Chromium, Brave, Edge, and Firefox) to
//! the local CiphArx desktop application over:
//! 1. Standard WebExtension Native Messaging 4-byte native-endian length-prefixed UTF-8
//!    JSON frames on `stdin`/`stdout` ([`framing`]), strictly bounded at 1 MiB.
//! 2. Authenticated local IPC ([`bridge`]) using `cipharx-platform::ipc` and
//!    `cipharx-ipc` with post-quantum **X-Wing** (`X25519 + ML-KEM-768`,
//!    `KEM_ALG_XWING_V1 = 0x01`) pairing and forward-secret **XChaCha20-Poly1305**
//!    (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`) encrypted sessions.
//! 3. Cross-platform native messaging host manifest rendering and registration
//!    ([`manifest`]) for Linux, macOS, and Windows.
//!
//! This crate is `#![forbid(unsafe_code)]` with zero GUI and zero database/store
//! dependencies.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod framing;
pub mod manifest;

/// Canonical WebExtension native messaging host identifier (`com.basedatum.cipharx.native_host`).
pub const NATIVE_HOST_NAME: &str = "com.basedatum.cipharx.native_host";

/// Maximum allowed WebExtension native messaging frame payload length (1 MiB).
pub const MAX_NATIVE_FRAME_BYTES: usize = 1024 * 1024;
