// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Travel Mode restoration, legacy state-file validation/cleanup, and activity recording (`T39`).

use std::fs;
use std::path::Path;

use crate::activity::{ActivityAction, ActivityEvent, record_activity};
use crate::travel::purge::{PurgedVaultRecord, TravelModeState, TravelRestoreReport};
use crate::util::{local_device_id_string, new_uuid_v7};
use crate::{ArxiphVault, StoreError, VaultOpenOptions};

/// Read an optional local [`TravelModeState`] file if present (returning default inactive state
/// when absent). Rejects symlinks, oversized files, and group/world-readable Unix permissions.
pub(crate) fn load_state_file(state_file_path: &Path) -> Result<TravelModeState, StoreError> {
    let meta = match fs::symlink_metadata(state_file_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TravelModeState::default());
        }
        Err(err) => return Err(StoreError::Io(err)),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(StoreError::Validation(format!(
            "travel mode state path '{}' must be a regular non-symlink file",
            state_file_path.display()
        )));
    }

    const MAX_TRAVEL_STATE_FILE_BYTES: u64 = 1024 * 1024;
    if meta.len() > MAX_TRAVEL_STATE_FILE_BYTES {
        return Err(StoreError::Validation(format!(
            "travel mode state file '{}' exceeds maximum size of {MAX_TRAVEL_STATE_FILE_BYTES} bytes",
            state_file_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(StoreError::Validation(format!(
                "travel mode state file '{}' has insecure permissions 0o{mode:03o} (expected 0o600)",
                state_file_path.display()
            )));
        }
    }

    let mut raw = Vec::new();
    let file = fs::File::open(state_file_path)?;
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_TRAVEL_STATE_FILE_BYTES + 1),
        &mut raw,
    )?;
    if (raw.len() as u64) > MAX_TRAVEL_STATE_FILE_BYTES {
        return Err(StoreError::Validation(format!(
            "travel mode state file '{}' exceeds maximum size of {MAX_TRAVEL_STATE_FILE_BYTES} bytes",
            state_file_path.display()
        )));
    }
    serde_json::from_slice(&raw)
        .map_err(|err| StoreError::Schema(format!("invalid travel mode state JSON: {err}")))
}

/// Disable Travel Mode and re-open each caller-supplied [`PurgedVaultRecord`] (obtained from an
/// off-device / remote restore source) for Private Base re-sync, returning both the
/// [`TravelRestoreReport`] and the live re-opened [`ArxiphVault`] handles.
pub(crate) async fn disable_travel_mode_open<F>(
    personal_vault: &ArxiphVault,
    state_file_path: &Path,
    purged_vaults: &[PurgedVaultRecord],
    now_ms: u64,
    mut open_for_resync: F,
) -> Result<(TravelRestoreReport, Vec<ArxiphVault>), StoreError>
where
    F: FnMut(&PurgedVaultRecord) -> VaultOpenOptions,
{
    personal_vault.ensure_unlocked()?;

    // Ensure no legacy plaintext state file remains on disk.
    let _ = remove_file_if_present(state_file_path)?;

    if purged_vaults.is_empty() {
        return Ok((
            TravelRestoreReport {
                restored_vault_ids: Vec::new(),
                pending_resync_vault_ids: Vec::new(),
            },
            Vec::new(),
        ));
    }

    let mut restored_vault_ids = Vec::new();
    let mut pending_resync_vault_ids = Vec::new();
    let mut opened_vaults = Vec::new();

    for record in purged_vaults {
        let mut open_opts = open_for_resync(record);

        if open_opts.privatebase_options.network_enabled {
            for peer in &record.resync_peers {
                let trimmed = peer.trim();
                if !trimmed.is_empty()
                    && !open_opts
                        .privatebase_options
                        .peers
                        .iter()
                        .any(|p| p == trimmed)
                {
                    open_opts.privatebase_options.peers.push(trimmed.to_owned());
                }
            }
            if open_opts.privatebase_options.virtual_device.is_none()
                && let Some(ref vd) = record.virtual_device_endpoint
            {
                let trimmed = vd.trim();
                if !trimmed.is_empty() {
                    open_opts.privatebase_options.virtual_device = Some(trimmed.to_owned());
                }
            }
        }

        if let Some(parent) = record.db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        match ArxiphVault::open(&record.db_path, open_opts).await {
            Ok(reopened) => {
                restored_vault_ids.push(record.vault_id);
                opened_vaults.push(reopened);
            }
            Err(_) => {
                pending_resync_vault_ids.push(record.vault_id);
            }
        }
    }

    let restored_ids_str: Vec<String> =
        restored_vault_ids.iter().map(ToString::to_string).collect();
    let pending_ids_str: Vec<String> = pending_resync_vault_ids
        .iter()
        .map(ToString::to_string)
        .collect();
    record_travel_activity(
        personal_vault,
        ActivityAction::TravelModeDisabled,
        now_ms,
        serde_json::json!({
            "restored_vault_ids": restored_ids_str,
            "pending_resync_vault_ids": pending_ids_str,
        }),
    );

    Ok((
        TravelRestoreReport {
            restored_vault_ids,
            pending_resync_vault_ids,
        },
        opened_vaults,
    ))
}

pub(crate) fn remove_file_if_present(path: &Path) -> Result<bool, StoreError> {
    #[cfg(windows)]
    {
        for attempt in 0..120u32 {
            match fs::remove_file(path) {
                Ok(()) => return Ok(true),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(err) if matches!(err.raw_os_error(), Some(32 | 33)) && attempt + 1 < 120 => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(err) => return Err(StoreError::Io(err)),
            }
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(StoreError::Io(err)),
    }
}

fn record_travel_activity(
    vault: &ArxiphVault,
    action: ActivityAction,
    now_ms: u64,
    detail: serde_json::Value,
) {
    if let Ok(event_id) = new_uuid_v7(now_ms) {
        let event = ActivityEvent {
            id: event_id,
            item_id: None,
            action,
            actor_device_id: local_device_id_string(vault.privatebase()),
            detail_json: detail.to_string(),
            occurred_at_ms: now_ms,
        };
        let _ = record_activity(vault, &event);
    }
}
