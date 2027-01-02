// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Server-side / vault-owner proposal column and table allowlist enforcement.
//!
//! Security invariants:
//! - Agent proposals may ONLY update (`ProposalOpKind::Set`) the explicitly allowlisted
//!   non-secret metadata columns ([`ALLOWED_PROPOSAL_COLUMNS`]) on [`VAULT_ITEMS_TABLE`].
//! - Any operation targeting another table (`item_uris`, `item_custom_fields`,
//!   `item_attachments`, etc.), using `Insert` / `Delete` / `CounterAdd` / file ops, or touching
//!   secret or AAD-bound versioning columns (`rev`, `key_version`, `item_type`, `trashed_at_ms`,
//!   `wrapped_item_key`, `password_secret`, etc.) is unconditionally rejected before merge.

use arxiph_store::schema::SECRET_COLUMNS;
use privatebase::agents::{OpSelection, ProposalDetail};
use privatebase::sync_engine::agent::review::{ProposalOpKind, ProposalOpReview};

use crate::AgentError;
use crate::scope::VAULT_ITEMS_TABLE;

/// Non-secret `vault_items` columns eligible for agent-seat proposals.
///
/// Strictly excludes every secret column (`wrapped_item_key`, `username_secret`,
/// `password_secret`, `totp_secret`, `notes_secret`, `payload_secret`), primary keys,
/// and internal AEAD/versioning columns (`id`, `item_type`, `key_version`, `rev`,
/// `trashed_at_ms`).
pub const ALLOWED_PROPOSAL_COLUMNS: &[&str] = &[
    "title",
    "subtitle",
    "icon_hint",
    "favorite",
    "reprompt",
    "folder_id",
];

/// Return `true` if `column` is an allowed non-secret `vault_items` metadata column for agent
/// proposals (never a secret column, PK, or AEAD-bound versioning column).
#[must_use]
pub fn is_allowed_proposal_column(column: &str) -> bool {
    let normalized = column.trim().to_ascii_lowercase();
    let is_secret = SECRET_COLUMNS
        .iter()
        .any(|&(table, secret_col)| table == VAULT_ITEMS_TABLE && secret_col == normalized);
    !is_secret && ALLOWED_PROPOSAL_COLUMNS.contains(&normalized.as_str())
}

/// Validate every selected operation in `detail` against Arxiph's table and column allowlist
/// before allowing [`crate::ArxiphAgentManager::merge_proposal_with`] to apply it.
pub fn validate_proposal_for_merge(
    detail: &ProposalDetail,
    selection: &OpSelection,
) -> Result<(), AgentError> {
    validate_proposal_ops(&detail.ops, selection)
}

/// Validate every operation in `ops` covered by `selection` against Arxiph's table/op/column
/// allowlist. Fails closed on empty selections, disallowed tables, non-`Set` ops, or disallowed
/// columns.
pub fn validate_proposal_ops(
    ops: &[ProposalOpReview],
    selection: &OpSelection,
) -> Result<(), AgentError> {
    let mut selected_count = 0usize;
    for op in ops {
        if !selection.contains(op.op_index) {
            continue;
        }
        selected_count += 1;
        if op.table != VAULT_ITEMS_TABLE {
            return Err(AgentError::InvalidScope(format!(
                "proposal op {} targets disallowed table '{}'; only '{VAULT_ITEMS_TABLE}' updates are permitted",
                op.op_index, op.table
            )));
        }
        if op.kind != ProposalOpKind::Set {
            return Err(AgentError::InvalidScope(format!(
                "proposal op {} uses disallowed operation '{}'; only column updates on '{VAULT_ITEMS_TABLE}' are permitted",
                op.op_index,
                op.kind.as_str()
            )));
        }
        let Some(column) = op.column.as_deref() else {
            return Err(AgentError::InvalidScope(format!(
                "proposal op {} is missing a target column name",
                op.op_index
            )));
        };
        if !is_allowed_proposal_column(column) {
            return Err(AgentError::InvalidScope(format!(
                "proposal op {} targets disallowed column '{}.{column}'; permitted columns: {}",
                op.op_index,
                op.table,
                ALLOWED_PROPOSAL_COLUMNS.join(", ")
            )));
        }
    }

    if selected_count == 0 {
        return Err(AgentError::InvalidScope(
            "proposal has no selected operations to merge".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use privatebase::sync_engine::SqlValue;
    use privatebase::sync_engine::agent::review::OpReviewStatus;

    use super::*;

    fn sample_op(
        op_index: u32,
        kind: ProposalOpKind,
        table: &str,
        column: Option<&str>,
    ) -> ProposalOpReview {
        ProposalOpReview {
            op_index,
            kind,
            table: table.to_owned(),
            pk: None,
            column: column.map(ToOwned::to_owned),
            before: None,
            proposed: Some(SqlValue::Text("value".to_owned())),
            status: OpReviewStatus::Clean,
            detail: None,
            proposed_cells: Vec::new(),
        }
    }

    #[test]
    fn allowed_proposal_columns_exclude_secrets_and_aead_metadata() {
        for &col in ALLOWED_PROPOSAL_COLUMNS {
            assert!(is_allowed_proposal_column(col));
        }
        for forbidden in [
            "id",
            "rev",
            "key_version",
            "item_type",
            "trashed_at_ms",
            "wrapped_item_key",
            "password_secret",
            "username_secret",
            "totp_secret",
            "notes_secret",
            "payload_secret",
            "uri",
            "",
        ] {
            assert!(
                !is_allowed_proposal_column(forbidden),
                "column '{forbidden}' must not be allowed in agent proposals"
            );
        }
    }

    #[test]
    fn validate_proposal_ops_allows_safe_metadata_sets_and_rejects_r7_bypasses() {
        let valid = [sample_op(
            0,
            ProposalOpKind::Set,
            VAULT_ITEMS_TABLE,
            Some("title"),
        )];
        assert!(validate_proposal_ops(&valid, &OpSelection::All).is_ok());

        // Attack 1: Insert phishing URI into item_uris.
        let phish_uri = [sample_op(0, ProposalOpKind::Insert, "item_uris", None)];
        assert!(matches!(
            validate_proposal_ops(&phish_uri, &OpSelection::All),
            Err(AgentError::InvalidScope(_))
        ));

        // Attack 2: Set on item_uris or item_custom_fields.
        let mutate_uri = [sample_op(0, ProposalOpKind::Set, "item_uris", Some("uri"))];
        assert!(matches!(
            validate_proposal_ops(&mutate_uri, &OpSelection::All),
            Err(AgentError::InvalidScope(_))
        ));

        // Attack 3: Corrupt AEAD-bound metadata (`rev`, `key_version`, `item_type`).
        for col in [
            "rev",
            "key_version",
            "item_type",
            "trashed_at_ms",
            "password_secret",
        ] {
            let corrupt = [sample_op(
                0,
                ProposalOpKind::Set,
                VAULT_ITEMS_TABLE,
                Some(col),
            )];
            assert!(
                matches!(
                    validate_proposal_ops(&corrupt, &OpSelection::All),
                    Err(AgentError::InvalidScope(_))
                ),
                "expected vault_items.{col} merge to be rejected"
            );
        }

        // Attack 4: Delete vault item or empty selection.
        let delete_item = [sample_op(
            0,
            ProposalOpKind::Delete,
            VAULT_ITEMS_TABLE,
            None,
        )];
        assert!(matches!(
            validate_proposal_ops(&delete_item, &OpSelection::All),
            Err(AgentError::InvalidScope(_))
        ));
        assert!(matches!(
            validate_proposal_ops(&valid, &OpSelection::Indices(vec![99])),
            Err(AgentError::InvalidScope(_))
        ));
    }
}
