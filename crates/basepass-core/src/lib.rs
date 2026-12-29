// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Portable, I/O-free domain model for BasePass.
//!
//! Defines the core types shared across every BasePass surface (desktop/mobile Rune app,
//! CLI, UniFFI mobile extensions, browser WASM core, native messaging host, and MCP
//! agent bridge): vaults, vault items, logins, passkeys, TOTP credentials, SSH keys,
//! payment cards, and secure notes. This crate never depends on UI frameworks or OS I/O.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Stable identifier for a BasePass vault (UUIDv7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultId(pub Uuid);

/// Stable identifier for a vault item (UUIDv7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ItemId(pub Uuid);

/// Supported categories of encrypted vault items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    Passkey,
    Totp,
    SshKey,
    SecureNote,
    Card,
    Identity,
}

/// Non-secret metadata header for a vault item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: ItemId,
    pub vault_id: VaultId,
    pub kind: ItemKind,
    pub title: String,
}
