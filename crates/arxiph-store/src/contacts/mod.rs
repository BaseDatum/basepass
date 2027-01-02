// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Handles, contacts and share-by-handle on Private Base (`pb.handles()`, `pb.contacts()`).
pub mod account;
pub mod directory;
pub mod errors;
pub mod handle;
pub mod inbox;
pub mod schema;
pub mod setup;
pub mod share;
pub mod types;

pub use account::AccountService;
pub use directory::ContactsService;
pub use errors::{is_owner_changed, user_message};
pub use handle::HandleService;
pub use inbox::InboxService;
pub use setup::{ContactsAuth, ContactsSetup, configure_contacts, subscribe_contact_notices};
pub use share::ShareService;
pub use types::*;
