// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread Tokio worker handlers for Wave 4 (`W4-APP-VIEWS`, T22, Seam W4-S5).
//!
//! Executes Watchtower offline audits, explicit opt-in HIBP range scans (`rustls` + PQ TLS),
//! Shared Vault RBAC listing / member invites / `.pbevidence` compliance export, in-memory
//! `basepass-import` previews/commits/exports (`0o600` owner-only files on Unix), and passkey
//! inventory loading strictly off the Rune UI thread.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use basepass_core::ids::ItemId;
use basepass_core::item::VaultItem;
use basepass_crypto::secret::{ExposeSecret, SecretBytes, secret_string};

/// Off-UI-thread zeroizing staging slot for the most recently previewed import file bytes so
/// file picker reads never bounce raw export payloads back to the UI thread. Cleared immediately
/// on vault lock, commit, or reset.
static PENDING_IMPORT_BYTES: Mutex<Option<SecretBytes>> = Mutex::new(None);

/// Zeroize and clear any staged off-UI-thread import payload bytes (called on lock/shutdown).
pub fn clear_pending_import_bytes() {
    stash_pending_import_bytes(None);
}

fn stash_pending_import_bytes(bytes: Option<SecretBytes>) {
    let old = {
        let Ok(mut slot) = PENDING_IMPORT_BYTES.lock() else {
            return;
        };
        std::mem::replace(&mut *slot, bytes)
    };
    drop(old);
}

fn take_pending_import_bytes() -> Option<SecretBytes> {
    let Ok(mut slot) = PENDING_IMPORT_BYTES.lock() else {
        return None;
    };
    slot.take()
}
use basepass_import::{
    ExportFormat, ImportCommitOptions, ImportWarning, ImportedAttachment, commit_import,
};
use basepass_store::{BasePassVault, ItemFilter, SharedVaultManager, StoreError, VaultStore as _};
use basepass_watchtower::{HibpClient, HibpConfig, WatchtowerConfig, WatchtowerEngine};
use privatebase::evidence::Period;
use privatebase::shares::ShareKind;

use crate::w4_views_state::{
    W4ViewsCommand, W4ViewsEvent, collect_passkey_inventory, parse_import_bundle,
};
use crate::worker::{WorkerEvent, WorkerInbox};

/// Wall-clock Unix milliseconds (used strictly inside the off-UI-thread worker).
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Push a locked event or non-fatal `W4ViewsEvent::Error` for a `StoreError`.
fn push_store_error(inbox: &WorkerInbox, context: &str, err: StoreError) {
    match err {
        StoreError::Locked | StoreError::SecretHandleInvalidated => {
            inbox.push(WorkerEvent::VaultLocked {
                reason: "Vault locked".to_owned(),
            });
        }
        other => {
            inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                message: format!("{context}: {other}"),
            }));
        }
    }
}

/// Load and decrypt all active (non-trashed) items from `vault`.
async fn load_active_items(vault: &BasePassVault) -> Result<Vec<VaultItem>, StoreError> {
    let metas = vault.list_items(&ItemFilter::default()).await?;
    let mut items = Vec::with_capacity(metas.len());
    for meta in metas {
        if meta.is_deleted() {
            continue;
        }
        items.push(vault.get_item(meta.id).await?);
    }
    Ok(items)
}

/// Load all decrypted attachments for `items` into memory for encrypted KDBX 4.1 export.
async fn load_attachments_map(
    vault: &BasePassVault,
    items: &[VaultItem],
) -> Result<HashMap<ItemId, Vec<ImportedAttachment>>, StoreError> {
    let mut out: HashMap<ItemId, Vec<ImportedAttachment>> = HashMap::new();
    for item in items {
        if item.metadata.attachments.is_empty() {
            continue;
        }
        let mut list = Vec::with_capacity(item.metadata.attachments.len());
        for att in &item.metadata.attachments {
            let bytes = vault.read_attachment(item.metadata.id, att.id).await?;
            list.push(ImportedAttachment {
                file_name: att.file_name.clone(),
                mime_type: att.mime_type.clone(),
                bytes,
            });
        }
        out.insert(item.metadata.id, list);
    }
    Ok(out)
}

/// Atomically write exported bytes to `dest_path` with `0o600` owner-only permissions on Unix.
fn write_export_file_secure(dest_path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if dest_path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "export destination path must not be empty",
        ));
    }
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_name = format!(
        ".{}.basepass-tmp-{}",
        dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export"),
        now_unix_ms()
    );
    let tmp_path = dest_path.with_file_name(tmp_name);

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;

    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    restrict_file_mode_owner_only(dest_path);
    Ok(())
}

#[cfg(unix)]
fn restrict_file_mode_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_mode_owner_only(_path: &Path) {}

/// Load all known shared vaults and members for the first shared vault via [`SharedVaultManager`].
fn load_shared_vaults_snapshot(
    vault: &BasePassVault,
) -> Result<
    (
        Vec<basepass_store::SharedVaultSummary>,
        Vec<basepass_store::SharedMemberInfo>,
    ),
    StoreError,
> {
    let shares = vault
        .privatebase()
        .shares()
        .map_err(StoreError::from_privatebase)?;
    let mgr = SharedVaultManager::new(vault);

    let mut summaries = Vec::new();
    for info in shares {
        if info.kind != ShareKind::Data {
            continue;
        }
        let share_id = info.id.to_hex();
        if let Ok(summary) = mgr.summarize_shared_vault(&share_id, None) {
            summaries.push(summary);
        }
    }

    let members = if let Some(first) = summaries.first() {
        mgr.list_members(&first.share_id).unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok((summaries, members))
}

/// Execute one [`W4ViewsCommand`] against `vault` off the UI thread, pushing resulting
/// [`WorkerEvent::W4Views`] events into `inbox`.
///
/// Returns `true` when the vault's item list changed and the worker loop should schedule a
/// `WorkerCommand::RefreshVault`.
pub async fn handle_w4_views_command(
    vault: Option<&Arc<BasePassVault>>,
    cmd: W4ViewsCommand,
    inbox: &WorkerInbox,
) -> bool {
    let Some(vault) = vault else {
        inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
            message: "No vault is currently open.".to_owned(),
        }));
        return false;
    };

    if vault.is_locked() {
        stash_pending_import_bytes(None);
        inbox.push(WorkerEvent::VaultLocked {
            reason: "Vault locked".to_owned(),
        });
        return false;
    }

    match cmd {
        W4ViewsCommand::RunOfflineWatchtower => match load_active_items(vault).await {
            Ok(items) => {
                let report = WatchtowerEngine::new().audit_offline(
                    &items,
                    now_unix_ms(),
                    &WatchtowerConfig::default(),
                );
                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::WatchtowerUpdated(
                    Box::new(report),
                )));
                false
            }
            Err(err) => {
                push_store_error(inbox, "Failed to run offline Watchtower audit", err);
                false
            }
        },
        W4ViewsCommand::RunOptInHibpScan => {
            let items = match load_active_items(vault).await {
                Ok(items) => items,
                Err(err) => {
                    push_store_error(inbox, "Failed to load vault items for HIBP scan", err);
                    return false;
                }
            };
            let mut report = WatchtowerEngine::new().audit_offline(
                &items,
                now_unix_ms(),
                &WatchtowerConfig::default(),
            );
            let client = match HibpClient::new(HibpConfig::default()) {
                Ok(client) => client,
                Err(err) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::HibpScanFailed {
                        message: format!("Failed to initialize HIBP client: {err}"),
                    }));
                    return false;
                }
            };
            match client.audit_items(&items).await {
                Ok(breached) => {
                    report.merge_findings(breached);
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::WatchtowerUpdated(
                        Box::new(report),
                    )));
                }
                Err(err) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::HibpScanFailed {
                        message: format!("HIBP breach scan failed: {err}"),
                    }));
                }
            }
            false
        }
        W4ViewsCommand::RefreshSharedVaults => match load_shared_vaults_snapshot(vault) {
            Ok((vaults, members)) => {
                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::SharedVaultsLoaded {
                    vaults,
                    members,
                }));
                false
            }
            Err(err) => {
                push_store_error(inbox, "Failed to load Shared Vaults", err);
                false
            }
        },
        W4ViewsCommand::InviteSharedMember {
            share_id,
            role,
            label,
        } => {
            let mgr = SharedVaultManager::new(vault);
            match mgr.invite_member(&share_id, role, label.as_deref()).await {
                Ok(uri) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::SharedInviteCreated {
                        invite_uri: secret_string(uri),
                    }));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::W4Views(W4ViewsEvent::SharedVaultsLoaded {
                            vaults,
                            members,
                        }));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to create shared vault invite", err),
            }
            false
        }
        W4ViewsCommand::ExportComplianceEvidence { share_id } => {
            let mgr = SharedVaultManager::new(vault);
            let period = Period::last_days(30, now_unix_ms() / 1_000);
            match mgr.export_and_verify_evidence(&share_id, period).await {
                Ok(report) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::EvidenceExported(
                        Box::new(report),
                    )));
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to export .pbevidence compliance pack", err);
                }
            }
            false
        }
        W4ViewsCommand::PreviewImport {
            format,
            bytes,
            password,
        } => {
            match parse_import_bundle(
                format,
                bytes.expose_secret(),
                password.as_ref(),
                vault.vault_id(),
                now_unix_ms(),
            ) {
                Ok(bundle) => {
                    let preview = bundle.preview();
                    // Drop `bundle` immediately so decrypted secrets do not linger; stash raw
                    // source bytes off-UI-thread until the user commits or locks the vault.
                    drop(bundle);
                    stash_pending_import_bytes(Some(bytes));
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::ImportPreviewReady(
                        Box::new(preview),
                    )));
                }
                Err(err) => {
                    stash_pending_import_bytes(None);
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                        message: err.to_string(),
                    }));
                }
            }
            false
        }
        W4ViewsCommand::CommitPendingImport {
            format,
            bytes,
            password,
            folders_as_tags,
        } => {
            let now_ms = now_unix_ms();
            let effective_bytes = if bytes.expose_secret().is_empty() {
                match take_pending_import_bytes() {
                    Some(stashed) => stashed,
                    None => {
                        inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                            message: "No pending import file loaded in memory.".to_owned(),
                        }));
                        return false;
                    }
                }
            } else {
                stash_pending_import_bytes(None);
                bytes
            };
            let bundle = match parse_import_bundle(
                format,
                effective_bytes.expose_secret(),
                password.as_ref(),
                vault.vault_id(),
                now_ms,
            ) {
                Ok(bundle) => bundle,
                Err(err) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                        message: err.to_string(),
                    }));
                    return false;
                }
            };
            drop(effective_bytes);
            let opts = ImportCommitOptions {
                folders_as_tags,
                target_folder_id: None,
            };
            match commit_import(vault.as_ref(), bundle, &opts, now_ms).await {
                Ok(report) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::ImportCommitted(
                        Box::new(report),
                    )));
                    true
                }
                Err(err) => {
                    inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                        message: format!("Import commit failed: {err}"),
                    }));
                    false
                }
            }
        }
        W4ViewsCommand::ExportVault {
            format,
            dest_path,
            password,
        } => {
            let now_ms = now_unix_ms();
            match format {
                ExportFormat::KeePassKdbx4 => {
                    let Some(pw) = password.filter(|p| !p.expose_secret().is_empty()) else {
                        inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                            message: "Enter a password to encrypt the KeePass KDBX 4.1 export."
                                .to_owned(),
                        }));
                        return false;
                    };
                    let items = match load_active_items(vault).await {
                        Ok(items) => items,
                        Err(err) => {
                            push_store_error(inbox, "Failed to load items for KDBX export", err);
                            return false;
                        }
                    };
                    let attachments = match load_attachments_map(vault, &items).await {
                        Ok(map) => map,
                        Err(err) => {
                            push_store_error(
                                inbox,
                                "Failed to load attachments for KDBX export",
                                err,
                            );
                            return false;
                        }
                    };
                    match basepass_import::keepass::export_kdbx(&items, &attachments, &pw, now_ms) {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                                    message: format!("Failed to write KDBX export file: {err}"),
                                }));
                            } else {
                                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::VaultExported {
                                    format,
                                    warnings: Vec::new(),
                                }));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                                message: format!("KDBX export failed: {err}"),
                            }));
                        }
                    }
                }
                ExportFormat::FidoCxf => {
                    let items = match load_active_items(vault).await {
                        Ok(items) => items,
                        Err(err) => {
                            push_store_error(inbox, "Failed to load items for CXF export", err);
                            return false;
                        }
                    };
                    match basepass_import::cxf::export_cxf_json(&items, "BasePass", now_ms) {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                                    message: format!("Failed to write FIDO CXF export file: {err}"),
                                }));
                            } else {
                                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::VaultExported {
                                    format,
                                    warnings: vec![ImportWarning {
                                        code: "cxf_unencrypted_export".to_owned(),
                                        message: "FIDO CXF JSON export is unencrypted. Protect or delete after transfer."
                                            .to_owned(),
                                    }],
                                }));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                                message: format!("FIDO CXF export failed: {err}"),
                            }));
                        }
                    }
                }
                ExportFormat::PrivateBaseBackup => {
                    match basepass_import::backup::export_privatebase_backup_with_warnings(
                        vault.privatebase(),
                        &dest_path,
                    ) {
                        Ok((_report, warnings)) => {
                            restrict_file_mode_owner_only(&dest_path);
                            inbox.push(WorkerEvent::W4Views(W4ViewsEvent::VaultExported {
                                format,
                                warnings,
                            }));
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::W4Views(W4ViewsEvent::Error {
                                message: format!("Private Base backup export failed: {err}"),
                            }));
                        }
                    }
                }
            }
            false
        }
        W4ViewsCommand::RefreshPasskeys => match load_active_items(vault).await {
            Ok(items) => {
                let entries = collect_passkey_inventory(&items);
                inbox.push(WorkerEvent::W4Views(W4ViewsEvent::PasskeysLoaded(entries)));
                false
            }
            Err(err) => {
                push_store_error(inbox, "Failed to load stored passkeys", err);
                false
            }
        },
    }
}
