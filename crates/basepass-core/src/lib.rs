// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Portable, I/O-free domain model for BasePass.
//!
//! Defines the core types shared across every BasePass surface (desktop/mobile Rune app,
//! CLI, UniFFI mobile extensions, browser WASM core, native messaging host, and MCP
//! agent bridge): identifiers, typed vault items, URI matching, password/passphrase
//! generation, strength estimation, TOTP, QR matrices, and stored passkeys.
//!
//! This crate performs zero OS I/O, never reads the system clock, never depends on UI
//! frameworks, and stays `wasm32-unknown-unknown`-clean.

#![forbid(unsafe_code)]

pub mod ids;
pub mod item;
pub mod uri;

pub mod generator;
pub mod qr;
pub mod strength;
pub mod totp;

pub mod passkey;

pub use basepass_crypto::ItemType;
