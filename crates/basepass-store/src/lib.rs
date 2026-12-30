// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encrypted local-first persistence and sync layer backed by Private Base.
//!
//! Maps BasePass vaults, secret-column item payloads, password history, sealed blob
//! attachments, Sends, and data Requests onto `privatebase` encrypted SQLite databases
//! with post-quantum-hybrid CRDT replication and key-evicting vault lock state.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors surfaced by the BasePass persistence and synchronization layer.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The vault must be unlocked before accessing encrypted records.
    #[error("vault is locked")]
    Locked,
    /// Underlying Private Base storage or sync failure.
    #[error("privatebase error: {0}")]
    PrivateBase(String),
}

pub use basepass_core::ItemType;
pub use basepass_core::ids::{ItemId, VaultId};
pub use basepass_core::item::ItemMetadata;
pub use privatebase;
