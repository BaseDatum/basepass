// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for `arxiph_agent::agent_handle` (contract §8, §11.4, §14).

use arxiph_agent::agent_handle::{AGENT_DELIVERY_EXPIRES_IN_SECS, delivery_grant_label};
use arxiph_agent::{
    AGENT_DELIVERY_ACCESS_MODE, AgentCapabilities, AgentModelDisclosure, AgentPlacement,
    SeatAccessMode, agent_address_for, delivery_scope, is_agent_address, requires_cloud_disclosure,
};
use arxiph_core::ids::ItemId;
use device_keys::agent_types::{AGENT_GRANT_MAX_LABEL_BYTES, AGENT_GRANT_MAX_TTL_SECS};

#[test]
fn agent_address_for_formats_suffix() {
    assert_eq!(agent_address_for("sky"), "@sky-agent");
    assert_eq!(agent_address_for("alice_1"), "@alice_1-agent");
    assert_eq!(agent_address_for("sky.42"), "@sky.42-agent");
    assert!(is_agent_address(&agent_address_for("sky")));
}

#[test]
fn is_agent_address_detects_suffix_only() {
    for valid in [
        "@sky-agent",
        "sky-agent",
        "  @SKY-AGENT  ",
        "@alice_1-agent",
        "@sky.42-agent",
    ] {
        assert!(
            is_agent_address(valid),
            "expected {valid:?} to be recognised as an agent address"
        );
    }

    for non_agent in [
        "@sky",
        "sky",
        "@agent",
        "@sky_agent",
        "sky_agent",
        "@-agent",
        "-agent",
        "",
        "   ",
        "@",
        "@sky agent-agent",
        "@sk\u{00ff}-agent",
        "@sky-agent-extra",
        "@agent-sky",
    ] {
        assert!(
            !is_agent_address(non_agent),
            "expected {non_agent:?} not to be recognised as an agent address"
        );
    }
}

#[test]
fn delivery_scope_is_single_item_read_only() {
    let item_id = ItemId::new_v7(1_767_052_800_000, [0x42; 10]);
    let scope = delivery_scope(item_id);

    assert_eq!(scope.item_ids, vec![item_id]);
    assert!(!scope.allow_proposals);
    assert!(!scope.include_attachments);
    assert_eq!(scope.capabilities(), AgentCapabilities::read_only());
    assert!(scope.validate().is_ok());
    assert_eq!(scope.describe(), "1 item (read-only)");
}

#[test]
fn delivery_grant_label_truncates_to_64() {
    assert_eq!(
        delivery_grant_label("Claude Code", "Alice"),
        "Claude Code · from Alice"
    );
    assert_eq!(
        delivery_grant_label("  Codex  ", "  @alice  "),
        "Codex · from @alice"
    );

    let long = delivery_grant_label("Production Coding Assistant", &"a".repeat(80));
    assert_eq!(long.chars().count(), 64);
    assert!(long.starts_with("Production Coding Assistant · from "));
    assert!(long.len() <= AGENT_GRANT_MAX_LABEL_BYTES);

    let accented = delivery_grant_label("Agent", &"é".repeat(80));
    assert_eq!(accented.chars().count(), 64);
    assert!(accented.len() <= AGENT_GRANT_MAX_LABEL_BYTES);

    let emoji = delivery_grant_label("Agent", &"🔑".repeat(40));
    assert!(emoji.chars().count() <= 64);
    assert!(emoji.len() <= AGENT_GRANT_MAX_LABEL_BYTES);

    assert_eq!(delivery_grant_label("Claude Code", ""), "Claude Code");
    assert_eq!(delivery_grant_label("", "Alice"), "from Alice");
    assert_eq!(delivery_grant_label("   ", "   "), "");
}

#[test]
fn delivery_access_mode_is_use_only() {
    assert_eq!(AGENT_DELIVERY_ACCESS_MODE, SeatAccessMode::UseOnly);
    assert!(AGENT_DELIVERY_ACCESS_MODE.is_use_only());
    assert!(!AGENT_DELIVERY_ACCESS_MODE.allows_reveal());
    assert_eq!(AGENT_DELIVERY_EXPIRES_IN_SECS, 7 * 86_400);
    const _: () = assert!(AGENT_DELIVERY_EXPIRES_IN_SECS <= AGENT_GRANT_MAX_TTL_SECS);
    assert!(!requires_cloud_disclosure(
        AGENT_DELIVERY_ACCESS_MODE,
        &AgentPlacement::OnDevice,
        &AgentModelDisclosure::Unknown,
    ));
}
