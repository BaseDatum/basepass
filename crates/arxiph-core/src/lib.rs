// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Portable, I/O-free domain model for Arxiph.
//!
//! Defines the core types shared across every Arxiph surface (desktop/mobile Rune app,
//! CLI, UniFFI mobile extensions, browser WASM core, native messaging host, and MCP
//! agent bridge): identifiers, typed vault items, URI matching, password/passphrase
//! generation, strength estimation, TOTP, QR matrices, and stored passkeys.
//!
//! This crate performs zero OS I/O, never reads the system clock, never depends on UI
//! frameworks, and stays `wasm32-unknown-unknown`-clean.

#![forbid(unsafe_code)]

pub mod contact_qr;
pub mod handles;
pub mod ids;
pub mod invite_qr;
pub mod item;
pub mod link_url;
pub mod uri;

#[cfg(feature = "generator")]
pub mod generator;
#[cfg(feature = "qr")]
pub mod qr;
#[cfg(feature = "strength")]
pub mod strength;
pub mod totp;

pub mod passkey;
pub mod project;

pub use arxiph_crypto::ItemType;
pub use project::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, DEFAULT_VIEWER_KEY_ID,
    ENV_LINK_HOST, ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_ENVIRONMENT,
    ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, ENV_PRIVATEBASE_RELAY_URL,
    ENV_PRIVATEBASE_VD_ADDR, hosted_relay_ws_url,
};
