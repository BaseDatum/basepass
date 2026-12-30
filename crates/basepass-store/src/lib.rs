// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encrypted local-first persistence and CRDT sync layer backed by Private Base.
//!
//! Maps BasePass vaults, secret-column item payloads, password history, sealed blob
//! attachments, passkeys, folders, tags, Sends, data Requests, and metadata-only activity
//! logs onto [`privatebase::PrivateBase`] encrypted SQLite databases with post-quantum
//! hybrid CRDT replication, key-evicting vault lock, and `ReceiveAndPark` locked sync.

#![forbid(unsafe_code)]

pub mod activity;
pub mod attachments;
pub mod error;
pub mod folders;
pub mod history;
pub mod items;
pub mod requests;
pub mod schema;
pub mod search;
pub mod sends;
pub mod shared;
pub mod tags;
pub mod traits;
pub mod trash;
pub(crate) mod util;
pub mod vault;
pub mod watch;

pub use activity::{ActivityAction, ActivityEvent};
pub use basepass_core::ItemType;
pub use basepass_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
pub use basepass_core::item::{Folder, ItemMetadata, VaultItem};
pub use error::StoreError;
pub use history::PasswordHistorySnapshot;
pub use privatebase;
pub use search::{SearchHit, SearchQuery};
pub use shared::{
    EvictionRotationReport, EvidenceExportReport, MAX_SHARED_VAULT_MEMBERS, PERSONAL_VAULT_DB_NAME,
    SharedMemberInfo, SharedVaultManager, SharedVaultSummary, TenantAnchorOptions, VaultGroup,
    VaultGroupLockReport, VaultRole,
};
pub use tags::TagRecord;
pub use traits::{ItemFilter, VaultStore};
pub use trash::{TRASH_RETENTION_MS, TrashPurgeReport};
pub use vault::{
    BasePassVault, DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
    DEFAULT_PRIVATEBASE_AUTH_ISSUER, DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_JWKS_URL,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_PRIVATEBASE_APP_ID,
    ENV_PRIVATEBASE_AUTH_ISSUER, ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_JWKS_URL,
    ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, PrivateBaseProjectConfig,
    VaultOpenOptions, VaultPasskeyStorage, VaultProfile,
};
pub use watch::ItemChangeEvent;
