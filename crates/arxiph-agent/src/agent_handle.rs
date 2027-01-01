// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Agent address formatting and single-item delivery grant helpers (contract §8, §11.4).
//!
//! Private Base v1 agent seats do not hold directory handles and directory syntax forbids `-`,
//! so Arxiph addresses a user's agents at `@<owner_handle>-agent`. Deliveries to an agent
//! address arrive in the owner's Inbox flagged for agents; the owner explicitly saves the item
//! and grants it through the existing [`crate::GrantSeatRequest`] flow with [`delivery_scope`]
//! and [`AGENT_DELIVERY_ACCESS_MODE`] (use-only, single item, 7-day expiry, no proposals, no
//! attachments).

use arxiph_core::ids::ItemId;
use device_keys::agent_types::AGENT_GRANT_MAX_LABEL_BYTES;

use crate::{ArxiphSeatScope, SeatAccessMode};

/// Default secret access mode for grants created from an agent-addressed delivery.
pub const AGENT_DELIVERY_ACCESS_MODE: SeatAccessMode = SeatAccessMode::UseOnly;

/// Default grant lifetime (7 days) for grants created from an agent-addressed delivery.
pub const AGENT_DELIVERY_EXPIRES_IN_SECS: u64 = 7 * 86_400;

/// Maximum character count for a grant label returned by [`delivery_grant_label`].
const DELIVERY_GRANT_LABEL_MAX_CHARS: usize = 64;

/// Format the agent address (`@<canonical>-agent`) for `owner_canonical_handle`.
#[must_use]
pub fn agent_address_for(owner_canonical_handle: &str) -> String {
    arxiph_core::handles::display_agent_address(owner_canonical_handle)
}

/// Return `true` when `input` parses as an Arxiph agent address (`@<handle>-agent`).
///
/// Human lookalikes ending in `_agent` return `false`; agent routing is strictly bound to the
/// `-agent` suffix rejected by Private Base handle syntax.
#[must_use]
pub fn is_agent_address(input: &str) -> bool {
    arxiph_core::handles::parse_recipient(input).is_ok_and(|recipient| recipient.for_agent)
}

/// Scope for one delivered item: `item_ids = vec![item_id]`, `allow_proposals = false`,
/// `include_attachments = false`.
#[must_use]
pub fn delivery_scope(item_id: ItemId) -> ArxiphSeatScope {
    ArxiphSeatScope {
        item_ids: vec![item_id],
        allow_proposals: false,
        include_attachments: false,
    }
}

/// Label for the grant: `"<seat label> · from <contact display name>"` truncated to 64 chars.
///
/// Truncation respects UTF-8 character boundaries and also enforces Private Base's
/// [`AGENT_GRANT_MAX_LABEL_BYTES`] (128-byte) limit so the returned label is accepted by
/// [`crate::ArxiphAgentManager::grant_seat`].
#[must_use]
pub fn delivery_grant_label(seat_label: &str, contact_display_name: &str) -> String {
    let seat = seat_label.trim();
    let contact = contact_display_name.trim();
    let full = match (seat.is_empty(), contact.is_empty()) {
        (false, false) => format!("{seat} · from {contact}"),
        (false, true) => seat.to_owned(),
        (true, false) => format!("from {contact}"),
        (true, true) => String::new(),
    };

    let mut out = String::with_capacity(full.len().min(AGENT_GRANT_MAX_LABEL_BYTES));
    for (idx, ch) in full.chars().enumerate() {
        if idx >= DELIVERY_GRANT_LABEL_MAX_CHARS
            || out.len() + ch.len_utf8() > AGENT_GRANT_MAX_LABEL_BYTES
        {
            break;
        }
        out.push(ch);
    }
    out
}
