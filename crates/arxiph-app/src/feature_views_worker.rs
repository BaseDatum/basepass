// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread Tokio worker handlers for Wave 4 (`W4-APP-VIEWS`, T22, Seam W4-S5).
//!
//! Executes Watchtower offline audits, explicit opt-in HIBP range scans (`rustls` + PQ TLS),
//! Shared Vault RBAC listing / member invites / `.pbevidence` compliance export, in-memory
//! `arxiph-import` previews/commits/exports (`0o600` owner-only files on Unix), and passkey
//! inventory loading strictly off the Rune UI thread.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretBytes, secret_string};
use arxiph_import::{
    ExportFormat, ImportCommitOptions, ImportWarning, ImportedAttachment, commit_import,
};
use arxiph_store::requests::{RequestService, SubmittedAnswerValue, responder};
use arxiph_store::shared::rbac;
use arxiph_store::{
    ArxiphVault, EmergencyAccessManager, ItemFilter, ManagedLocalVault, PrivateBaseProjectConfig,
    SharedVaultManager, StoreError, TravelModeManager, TravelModeState, VaultOpenOptions,
    VaultStore as _,
};
use arxiph_watchtower::{HibpClient, HibpConfig, WatchtowerConfig, WatchtowerEngine};
use privatebase::evidence::Period;
use privatebase::shares::{AcceptShareDestination, ShareKind, ShareMode, ShareOptions};

use crate::feature_views_state::{
    FeatureViewsCommand, FeatureViewsEvent, collect_passkey_inventory, encode_hex_lower,
    parse_import_bundle,
};
use crate::worker::{WorkerEvent, WorkerInbox};

/// Resolve the device-local Travel Mode state path beside the personal vault (used only to
/// remove any legacy plaintext state file on enable/disable).
fn travel_mode_state_path() -> PathBuf {
    crate::resolve_mobile_vault_path().with_file_name("travel-mode.json")
}

/// Locate an existing local SQLite replica for a non-safe vault without fabricating nonexistent
/// filenames. Inspects `<base_dir>/dbs/catalog.json` first, then `<base_dir>/<vault_id>.db`.
fn resolve_managed_local_vault_path(
    base_dir: &Path,
    vault_id: arxiph_core::ids::VaultId,
    vault_name: &str,
) -> Option<PathBuf> {
    let catalog_path = base_dir.join("dbs").join("catalog.json");
    if let Ok(bytes) = std::fs::read(&catalog_path)
        && let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(dbs) = doc.get("databases").and_then(serde_json::Value::as_object)
    {
        for (name, id_val) in dbs {
            let Some(id_hex) = id_val.as_str() else {
                continue;
            };
            if name == vault_name || name.eq_ignore_ascii_case(&vault_id.to_string()) {
                let candidate = base_dir.join("dbs").join(format!("{id_hex}.sqlite"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let by_id = base_dir.join(format!("{vault_id}.db"));
    if by_id.is_file() {
        return Some(by_id);
    }
    None
}

/// Wall-clock Unix milliseconds (used strictly inside the off-UI-thread worker).
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Push a locked event or non-fatal `FeatureViewsEvent::Error` for a `StoreError`.
fn push_store_error(inbox: &WorkerInbox, context: &str, err: StoreError) {
    match err {
        StoreError::Locked | StoreError::SecretHandleInvalidated => {
            inbox.push(WorkerEvent::VaultLocked {
                reason: "Vault locked".to_owned(),
            });
        }
        other => {
            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                message: format!("{context}: {other}"),
            }));
        }
    }
}

/// Load and decrypt all active (non-trashed) items from `vault`.
async fn load_active_items(vault: &ArxiphVault) -> Result<Vec<VaultItem>, StoreError> {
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
    vault: &ArxiphVault,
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
        ".{}.arxiph-tmp-{}",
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
    vault: &ArxiphVault,
) -> Result<
    (
        Vec<arxiph_store::SharedVaultSummary>,
        Vec<arxiph_store::SharedMemberInfo>,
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

/// Execute one [`FeatureViewsCommand`] against `vault` off the UI thread, pushing resulting
/// [`WorkerEvent::W4Views`] events into `inbox`.
///
/// Returns `true` when the vault's item list changed and the worker loop should schedule a
/// `WorkerCommand::RefreshVault`.
pub async fn handle_feature_views_command(
    vault: Option<&Arc<ArxiphVault>>,
    cmd: FeatureViewsCommand,
    pending_import_bytes: &mut Option<SecretBytes>,
    inbox: &WorkerInbox,
) -> bool {
    let Some(vault) = vault else {
        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
            message: "No vault is currently open.".to_owned(),
        }));
        return false;
    };

    if vault.is_locked() {
        *pending_import_bytes = None;
        inbox.push(WorkerEvent::VaultLocked {
            reason: "Vault locked".to_owned(),
        });
        return false;
    }

    match cmd {
        FeatureViewsCommand::RunOfflineWatchtower => match load_active_items(vault).await {
            Ok(items) => {
                let report = WatchtowerEngine::new().audit_offline(
                    &items,
                    now_unix_ms(),
                    &WatchtowerConfig::default(),
                );
                let hw_keys: Vec<arxiph_watchtower::HardwareUnlockKeyInfo> =
                    arxiph_platform::recovery::list_recovery_factors(vault.privatebase())
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|factor| match factor.kind {
                            privatebase::sync_engine::FactorKind::Fido2HmacSecret {
                                rp_id, ..
                            }
                            | privatebase::sync_engine::FactorKind::PasskeyPrf { rp_id, .. } => {
                                Some(arxiph_watchtower::HardwareUnlockKeyInfo {
                                    id: format!("{:?}", factor.factor_id),
                                    label: format!("Security Key ({rp_id})"),
                                    rp_id,
                                })
                            }
                            _ => None,
                        })
                        .collect();
                let pb_posture = arxiph_store::probe_private_base_pq_posture();
                let pb_caps = arxiph_watchtower::PrivateBasePqCapabilities {
                    ratchet_frame_pq: pb_posture.ratchet_frame_pq,
                    relay_strict_pq_handshake: pb_posture.relay_strict_pq_handshake,
                    iroh_strict_pq_transport: pb_posture.iroh_strict_pq_transport,
                };
                let q_report = arxiph_watchtower::audit_quantum_exposure_with_capabilities(
                    &items, &hw_keys, &pb_caps,
                );
                inbox.push(WorkerEvent::FeatureViews(
                    FeatureViewsEvent::QuantumExposureUpdated(Box::new(q_report)),
                ));
                inbox.push(WorkerEvent::FeatureViews(
                    FeatureViewsEvent::WatchtowerUpdated(Box::new(report)),
                ));
                false
            }
            Err(err) => {
                push_store_error(inbox, "Failed to run offline Watchtower audit", err);
                false
            }
        },
        FeatureViewsCommand::RunOptInHibpScan => {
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
            let security_level = vault.security_level().unwrap_or_default();
            let client = match HibpClient::new(HibpConfig {
                security_level,
                ..HibpConfig::default()
            }) {
                Ok(client) => client,
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::HibpScanFailed {
                            message: format!("Failed to initialize HIBP client: {err}"),
                        },
                    ));
                    return false;
                }
            };
            match client.audit_items(&items).await {
                Ok(breached) => {
                    if let Some(obs) = client.last_tls_observation()
                        && !obs.is_post_quantum
                    {
                        let pb_posture = arxiph_store::probe_private_base_pq_posture();
                        let pb_caps = arxiph_watchtower::PrivateBasePqCapabilities {
                            ratchet_frame_pq: pb_posture.ratchet_frame_pq,
                            relay_strict_pq_handshake: pb_posture.relay_strict_pq_handshake,
                            iroh_strict_pq_transport: pb_posture.iroh_strict_pq_transport,
                        };
                        let upstream_warn = vec![arxiph_watchtower::ClassicalUpstreamTlsInfo {
                            host: obs.host,
                            negotiated_group: obs.negotiated_group,
                            source: "Watchtower HIBP".to_owned(),
                        }];
                        let q_report = arxiph_watchtower::audit_quantum_exposure_with_upstream_tls(
                            &items,
                            &[],
                            &pb_caps,
                            &upstream_warn,
                        );
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::QuantumExposureUpdated(Box::new(q_report)),
                        ));
                    }
                    report.merge_findings(breached);
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::WatchtowerUpdated(Box::new(report)),
                    ));
                }
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::HibpScanFailed {
                            message: format!("HIBP breach scan failed: {err}"),
                        },
                    ));
                }
            }
            false
        }
        FeatureViewsCommand::RefreshSharedVaults => {
            match load_shared_vaults_snapshot(vault) {
                Ok((vaults, members)) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                    ));
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to load Shared Vaults", err);
                }
            }
            if let Ok(offers) = rbac::list_pending_share_offers(vault) {
                inbox.push(WorkerEvent::FeatureViews(
                    FeatureViewsEvent::SharedOffersUpdated { offers },
                ));
            }
            false
        }
        FeatureViewsCommand::CreateSharedVault { name, role } => {
            let clean_name = name.trim();
            if clean_name.is_empty() {
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: "Failed to create shared vault: name must not be empty.".to_owned(),
                }));
                return false;
            }
            if let Err(err) = arxiph_store::shared::ensure_not_personal_vault_for_sharing(vault) {
                push_store_error(inbox, "Failed to create shared vault", err);
                return false;
            }
            let mut opts = ShareOptions::role(role.to_privatebase());
            opts.mode = if role.can_write_items() {
                ShareMode::Edit
            } else {
                ShareMode::Read
            };
            opts.display_hint = Some(clean_name.to_owned());
            match rbac::create_shared_vault_with_id(vault, opts).await {
                Ok((share_id, invite_uri)) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedVaultCreated {
                            share_id: share_id.clone(),
                            invite_uri,
                        },
                    ));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                        ));
                    }
                    let mgr = SharedVaultManager::new(vault);
                    if let Ok(members) = mgr.list_members(&share_id) {
                        let rejected_writes =
                            rbac::list_rejected_writes(vault, &share_id).unwrap_or_default();
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedMembersLoaded {
                                share_id,
                                members,
                                rejected_writes,
                            },
                        ));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to create shared vault", err),
            }
            false
        }
        FeatureViewsCommand::AcceptSharedVaultInvite {
            invite_uri,
            local_name,
        } => {
            let mgr = SharedVaultManager::new(vault);
            let db_name = {
                let trimmed = local_name.trim();
                if trimmed.is_empty() {
                    format!("shared-{}", now_unix_ms())
                } else {
                    trimmed.to_owned()
                }
            };
            if arxiph_store::shared::is_personal_vault_name(&db_name) {
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: format!(
                        "Failed to accept shared vault invite: {}",
                        arxiph_store::shared::PERSONAL_VAULT_SHARE_REFUSAL
                    ),
                }));
                return false;
            }
            match mgr
                .accept_shared_vault_invite(
                    invite_uri.expose_secret(),
                    AcceptShareDestination::database(db_name),
                )
                .await
            {
                Ok(info) => {
                    let share_id = info.id.to_hex();
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedVaultAccepted {
                            share_id: share_id.clone(),
                        },
                    ));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                        ));
                    }
                    if let Ok(offers) = rbac::list_pending_share_offers(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedOffersUpdated { offers },
                        ));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to accept shared vault invite", err),
            }
            false
        }
        FeatureViewsCommand::LoadSharedMembers { share_id } => {
            let mgr = SharedVaultManager::new(vault);
            match mgr.list_members(&share_id) {
                Ok(members) => {
                    let rejected_writes =
                        rbac::list_rejected_writes(vault, &share_id).unwrap_or_default();
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedMembersLoaded {
                            share_id,
                            members,
                            rejected_writes,
                        },
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to load shared vault members", err),
            }
            false
        }
        FeatureViewsCommand::InviteSharedMember {
            share_id,
            role,
            label,
        } => {
            let mgr = SharedVaultManager::new(vault);
            match mgr.invite_member(&share_id, role, label.as_deref()).await {
                Ok(uri) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedInviteCreated {
                            invite_uri: secret_string(uri),
                        },
                    ));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                        ));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to create shared vault invite", err),
            }
            false
        }
        FeatureViewsCommand::ChangeSharedMemberRole {
            share_id,
            member_id_hex,
            role,
        } => {
            let mgr = SharedVaultManager::new(vault);
            match mgr.set_member_role(&share_id, &member_id_hex, role).await {
                Ok(member) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedMemberRoleChanged {
                            share_id: share_id.clone(),
                            member,
                        },
                    ));
                    if let Ok(members) = mgr.list_members(&share_id) {
                        let rejected_writes =
                            rbac::list_rejected_writes(vault, &share_id).unwrap_or_default();
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedMembersLoaded {
                                share_id,
                                members,
                                rejected_writes,
                            },
                        ));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to update member role", err),
            }
            false
        }
        FeatureViewsCommand::EvictSharedMember {
            share_id,
            member_id_hex,
        } => {
            let mgr = SharedVaultManager::new(vault);
            let now_ms = now_unix_ms();
            let security_level = match vault.security_level() {
                Ok(level) => level,
                Err(err) => {
                    push_store_error(inbox, "Failed to read vault security level", err);
                    return false;
                }
            };
            let recipients = match vault.resolve_share_recipient_keys(&share_id, &member_id_hex) {
                Ok(recipients) => recipients,
                Err(err) => {
                    push_store_error(
                        inbox,
                        "Cannot evict member: missing or incompatible recipient keys",
                        err,
                    );
                    return false;
                }
            };
            let issuer_sk = match vault.load_or_create_signing_key(security_level, now_ms) {
                Ok(sk) => sk,
                Err(err) => {
                    push_store_error(inbox, "Failed to load vault signing key", err);
                    return false;
                }
            };
            match mgr
                .evict_member_and_rotate_keys(
                    &share_id,
                    &member_id_hex,
                    &recipients,
                    &issuer_sk,
                    now_ms,
                )
                .await
            {
                Ok(report) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedMemberEvicted(Box::new(report)),
                    ));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                        ));
                    }
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to evict member and rotate vault keys", err)
                }
            }
            false
        }
        FeatureViewsCommand::LeaveSharedVault { share_id } => {
            match rbac::leave_shared_vault(vault, &share_id).await {
                Ok(()) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedVaultLeft { share_id },
                    ));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                        ));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to leave shared vault", err),
            }
            false
        }
        FeatureViewsCommand::ExportComplianceEvidence { share_id } => {
            let mgr = SharedVaultManager::new(vault);
            let period = Period::last_days(30, now_unix_ms() / 1_000);
            let verify_opts = arxiph_store::evidence_verify::VerifyOptions::default();
            match mgr
                .export_and_verify_evidence(&share_id, period, &verify_opts)
                .await
            {
                Ok(report) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::EvidenceExported(Box::new(report)),
                    ));
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to export .pbevidence compliance pack", err);
                }
            }
            false
        }
        FeatureViewsCommand::SaveComplianceEvidence {
            share_id,
            dest_path,
        } => {
            let mgr = SharedVaultManager::new(vault);
            let period = Period::last_days(30, now_unix_ms() / 1_000);
            let verify_opts = arxiph_store::evidence_verify::VerifyOptions::default();
            match mgr
                .export_and_verify_evidence(&share_id, period, &verify_opts)
                .await
            {
                Ok(report) => {
                    let verified_offline = report.verified_offline;
                    if let Err(err) = write_export_file_secure(&dest_path, &report.pack_bytes) {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                            message: format!("Failed to write .pbevidence pack: {err}"),
                        }));
                    } else {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::EvidenceExported(Box::new(report)),
                        ));
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::EvidenceSavedToDisk {
                                share_id,
                                dest_path,
                                verified_offline,
                            },
                        ));
                    }
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to export .pbevidence compliance pack", err);
                }
            }
            false
        }
        FeatureViewsCommand::PreviewImport {
            format,
            bytes,
            password,
        } => {
            if format == arxiph_import::ImportFormat::GenericCsv
                && let Ok(csv_preview) = arxiph_import::inspect_generic_csv(bytes.expose_secret())
            {
                inbox.push(WorkerEvent::FeatureViews(
                    FeatureViewsEvent::ImportCsvMappingReady(Box::new(csv_preview)),
                ));
            }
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
                    *pending_import_bytes = Some(bytes);
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::ImportPreviewReady(Box::new(preview)),
                    ));
                }
                Err(err) => {
                    *pending_import_bytes = None;
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: err.to_string(),
                    }));
                }
            }
            false
        }
        FeatureViewsCommand::PreviewAutoImport {
            explicit_format,
            file_name,
            bytes,
            password,
            csv_mapping,
        } => {
            let effective_bytes = if bytes.expose_secret().is_empty() {
                match pending_import_bytes.clone() {
                    Some(stashed) => stashed,
                    None => {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                            message: "No pending import file loaded in memory.".to_owned(),
                        }));
                        return false;
                    }
                }
            } else {
                bytes
            };
            let Some(resolved_format) = explicit_format.or_else(|| {
                arxiph_import::detect_import_format(
                    effective_bytes.expose_secret(),
                    file_name.as_deref(),
                )
            }) else {
                *pending_import_bytes = None;
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: "Could not detect the file format. Select a source format manually and try again."
                        .to_owned(),
                }));
                return false;
            };
            if resolved_format == arxiph_import::ImportFormat::GenericCsv
                && let Ok(csv_preview) = arxiph_import::inspect_generic_csv_with_mapping(
                    effective_bytes.expose_secret(),
                    csv_mapping.as_deref(),
                )
            {
                inbox.push(WorkerEvent::FeatureViews(
                    FeatureViewsEvent::ImportCsvMappingReady(Box::new(csv_preview)),
                ));
            }
            match arxiph_import::parse_with_registry(
                resolved_format,
                effective_bytes.expose_secret(),
                password.as_ref(),
                csv_mapping.as_deref(),
                vault.vault_id(),
                now_unix_ms(),
            ) {
                Ok(bundle) => {
                    let preview = bundle.preview();
                    drop(bundle);
                    *pending_import_bytes = Some(effective_bytes);
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::ImportPreviewReady(Box::new(preview)),
                    ));
                }
                Err(err) => {
                    // Keep stashed bytes when Generic CSV mapping needs user adjustment or a
                    // password-protected format asks for a decryption password.
                    let keep_stashed = resolved_format == arxiph_import::ImportFormat::GenericCsv
                        || matches!(err, arxiph_import::ImportError::PasswordRequired { .. });
                    if keep_stashed {
                        *pending_import_bytes = Some(effective_bytes);
                    } else {
                        *pending_import_bytes = None;
                    }
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: err.to_string(),
                    }));
                }
            }
            false
        }
        FeatureViewsCommand::CommitPendingImport {
            format,
            bytes,
            password,
            folders_as_tags,
        } => {
            let now_ms = now_unix_ms();
            let effective_bytes = if bytes.expose_secret().is_empty() {
                match pending_import_bytes.take() {
                    Some(stashed) => stashed,
                    None => {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                            message: "No pending import file loaded in memory.".to_owned(),
                        }));
                        return false;
                    }
                }
            } else {
                *pending_import_bytes = None;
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
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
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
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::ImportCommitted(Box::new(report)),
                    ));
                    true
                }
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: format!("Import commit failed: {err}"),
                    }));
                    false
                }
            }
        }
        FeatureViewsCommand::CommitMappedImport {
            format,
            bytes,
            password,
            folders_as_tags,
            csv_mapping,
        } => {
            let now_ms = now_unix_ms();
            let effective_bytes = if bytes.expose_secret().is_empty() {
                match pending_import_bytes.take() {
                    Some(stashed) => stashed,
                    None => {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                            message: "No pending import file loaded in memory.".to_owned(),
                        }));
                        return false;
                    }
                }
            } else {
                *pending_import_bytes = None;
                bytes
            };
            let bundle = match arxiph_import::parse_with_registry(
                format,
                effective_bytes.expose_secret(),
                password.as_ref(),
                csv_mapping.as_deref(),
                vault.vault_id(),
                now_ms,
            ) {
                Ok(bundle) => bundle,
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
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
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::ImportCommitted(Box::new(report)),
                    ));
                    true
                }
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: format!("Import commit failed: {err}"),
                    }));
                    false
                }
            }
        }
        FeatureViewsCommand::ExportVault {
            format,
            dest_path,
            password,
        } => {
            let now_ms = now_unix_ms();
            match format {
                ExportFormat::KeePassKdbx4 => {
                    let Some(pw) = password.filter(|p| !p.expose_secret().is_empty()) else {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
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
                    match arxiph_import::keepass::export_kdbx(&items, &attachments, &pw, now_ms) {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                    message: format!("Failed to write KDBX export file: {err}"),
                                }));
                            } else {
                                inbox.push(WorkerEvent::FeatureViews(
                                    FeatureViewsEvent::VaultExported {
                                        format,
                                        warnings: Vec::new(),
                                    },
                                ));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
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
                    match arxiph_import::cxf::export_cxf_json(&items, "Arxiph", now_ms) {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                    message: format!("Failed to write FIDO CXF export file: {err}"),
                                }));
                            } else {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::VaultExported {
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
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                message: format!("FIDO CXF export failed: {err}"),
                            }));
                        }
                    }
                }
                ExportFormat::BitwardenJson => {
                    let items = match load_active_items(vault).await {
                        Ok(items) => items,
                        Err(err) => {
                            push_store_error(
                                inbox,
                                "Failed to load items for Bitwarden JSON export",
                                err,
                            );
                            return false;
                        }
                    };
                    let folders = match vault.list_folders().await {
                        Ok(folders) => folders,
                        Err(err) => {
                            push_store_error(
                                inbox,
                                "Failed to load folders for Bitwarden JSON export",
                                err,
                            );
                            return false;
                        }
                    };
                    match arxiph_import::export::bitwarden::export_bitwarden_json(&items, &folders)
                    {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                    message: format!(
                                        "Failed to write Bitwarden JSON export file: {err}"
                                    ),
                                }));
                            } else {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::VaultExported {
                                    format,
                                    warnings: vec![ImportWarning {
                                        code: "bitwarden_json_unencrypted_export".to_owned(),
                                        message: "Bitwarden JSON export is unencrypted plaintext. Protect or delete after transfer."
                                            .to_owned(),
                                    }],
                                }));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                message: format!("Bitwarden JSON export failed: {err}"),
                            }));
                        }
                    }
                }
                ExportFormat::BitwardenCsv => {
                    let items = match load_active_items(vault).await {
                        Ok(items) => items,
                        Err(err) => {
                            push_store_error(
                                inbox,
                                "Failed to load items for Bitwarden CSV export",
                                err,
                            );
                            return false;
                        }
                    };
                    let folders = match vault.list_folders().await {
                        Ok(folders) => folders,
                        Err(err) => {
                            push_store_error(
                                inbox,
                                "Failed to load folders for Bitwarden CSV export",
                                err,
                            );
                            return false;
                        }
                    };
                    match arxiph_import::export::bitwarden::export_bitwarden_csv(&items, &folders) {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                    message: format!(
                                        "Failed to write Bitwarden CSV export file: {err}"
                                    ),
                                }));
                            } else {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::VaultExported {
                                    format,
                                    warnings: vec![ImportWarning {
                                        code: "bitwarden_csv_unencrypted_export".to_owned(),
                                        message: "Bitwarden CSV export is unencrypted plaintext. Protect or delete after transfer."
                                            .to_owned(),
                                    }],
                                }));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                message: format!("Bitwarden CSV export failed: {err}"),
                            }));
                        }
                    }
                }
                ExportFormat::GenericCsv => {
                    let items = match load_active_items(vault).await {
                        Ok(items) => items,
                        Err(err) => {
                            push_store_error(
                                inbox,
                                "Failed to load items for Generic CSV export",
                                err,
                            );
                            return false;
                        }
                    };
                    match arxiph_import::export::csv::export_generic_csv(&items) {
                        Ok(bytes) => {
                            if let Err(err) =
                                write_export_file_secure(&dest_path, bytes.expose_secret())
                            {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                    message: format!(
                                        "Failed to write Generic CSV export file: {err}"
                                    ),
                                }));
                            } else {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::VaultExported {
                                    format,
                                    warnings: vec![ImportWarning {
                                        code: "generic_csv_unencrypted_export".to_owned(),
                                        message: "Generic CSV export is unencrypted plaintext. Protect or delete after transfer."
                                            .to_owned(),
                                    }],
                                }));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                message: format!("Generic CSV export failed: {err}"),
                            }));
                        }
                    }
                }
                ExportFormat::PrivateBaseBackup => {
                    match arxiph_import::backup::export_privatebase_backup_with_warnings(
                        vault.privatebase(),
                        &dest_path,
                    ) {
                        Ok((_report, warnings)) => {
                            restrict_file_mode_owner_only(&dest_path);
                            inbox.push(WorkerEvent::FeatureViews(
                                FeatureViewsEvent::VaultExported { format, warnings },
                            ));
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                message: format!("Private Base backup export failed: {err}"),
                            }));
                        }
                    }
                }
            }
            false
        }
        FeatureViewsCommand::RefreshPasskeys => match load_active_items(vault).await {
            Ok(items) => {
                let entries = collect_passkey_inventory(&items);
                inbox.push(WorkerEvent::FeatureViews(
                    FeatureViewsEvent::PasskeysLoaded(entries),
                ));
                false
            }
            Err(err) => {
                push_store_error(inbox, "Failed to load stored passkeys", err);
                false
            }
        },
        FeatureViewsCommand::DeletePasskey {
            item_id,
            credential_id_hex,
        } => {
            let now_ms = now_unix_ms();
            let target_hex = credential_id_hex.to_ascii_lowercase();
            match vault.get_item(item_id).await {
                Ok(mut item) => {
                    let result = match &mut item.payload.content {
                        ItemContent::Passkey(_) => vault.trash_item(item_id, now_ms).await,
                        ItemContent::Login(login) => {
                            let before = login.passkeys.len();
                            login
                                .passkeys
                                .retain(|pk| encode_hex_lower(&pk.credential_id) != target_hex);
                            if login.passkeys.len() == before {
                                Err(StoreError::NotFound {
                                    kind: "passkey",
                                    id: credential_id_hex.clone(),
                                })
                            } else {
                                item.sync_metadata_from_payload();
                                vault.put_item(&item, now_ms).await.map(|_| ())
                            }
                        }
                        _ => Err(StoreError::Validation(
                            "Item does not contain a removable passkey.".to_owned(),
                        )),
                    };
                    match result {
                        Ok(()) => {
                            inbox.push(WorkerEvent::FeatureViews(
                                FeatureViewsEvent::PasskeyDeleted {
                                    item_id,
                                    credential_id_hex,
                                },
                            ));
                            if let Ok(items) = load_active_items(vault).await {
                                let entries = collect_passkey_inventory(&items);
                                inbox.push(WorkerEvent::FeatureViews(
                                    FeatureViewsEvent::PasskeysLoaded(entries),
                                ));
                            }
                            true
                        }
                        Err(err) => {
                            push_store_error(inbox, "Failed to delete passkey", err);
                            false
                        }
                    }
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to load passkey item for deletion", err);
                    false
                }
            }
        }
        FeatureViewsCommand::ExportPasskeysMetadata { dest_path } => {
            match load_active_items(vault).await {
                Ok(items) => {
                    let entries = collect_passkey_inventory(&items);
                    // Strictly public metadata only — private keys and PRF seeds are NEVER serialized.
                    let public_records: Vec<serde_json::Value> = entries
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "item_id": e.item_id.to_string(),
                                "item_title": e.item_title,
                                "rp_id": e.passkey.rp_id,
                                "rp_name": e.passkey.rp_name,
                                "user_name": e.passkey.user_name,
                                "display_name": e.passkey.display_name,
                                "credential_id_hex": e.credential_id_hex(),
                                "algorithm": format!("{:?}", e.passkey.algorithm),
                                "post_quantum": e.passkey.algorithm.is_post_quantum(),
                                "sign_count": e.passkey.sign_count,
                                "backup_eligible": e.passkey.backup_flags.eligible,
                                "backup_state": e.passkey.backup_flags.backed_up,
                                "prf_configured": e.passkey.prf_seeds.is_some(),
                                "created_at_ms": e.passkey.created_at_ms,
                            })
                        })
                        .collect();
                    let count = public_records.len();
                    match serde_json::to_vec_pretty(&serde_json::json!({
                        "format": "arxiph-passkey-metadata-v1",
                        "note": "Public passkey inventory metadata only. Private keys and PRF seeds are never exported.",
                        "passkeys": public_records,
                    })) {
                        Ok(bytes) => {
                            if let Err(err) = write_export_file_secure(&dest_path, &bytes) {
                                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                    message: format!(
                                        "Failed to write passkey metadata export: {err}"
                                    ),
                                }));
                            } else {
                                inbox.push(WorkerEvent::FeatureViews(
                                    FeatureViewsEvent::PasskeysMetadataExported {
                                        dest_path,
                                        count,
                                    },
                                ));
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                                message: format!("Failed to encode passkey metadata JSON: {err}"),
                            }));
                        }
                    }
                    false
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to load passkeys for metadata export", err);
                    false
                }
            }
        }
        FeatureViewsCommand::RefreshTravelMode => {
            let mgr = TravelModeManager::new(vault, travel_mode_state_path());
            if let Err(err) = mgr.ensure_schema() {
                push_store_error(inbox, "Failed to initialize Travel Mode schema", err);
                return false;
            }
            let mut policies = match mgr.list_policies() {
                Ok(p) => p,
                Err(err) => {
                    push_store_error(inbox, "Failed to load Travel Mode policies", err);
                    return false;
                }
            };
            let personal_id = vault.vault_id();
            if !policies.iter().any(|p| p.vault_id == personal_id)
                && let Ok(policy) = mgr.set_vault_safe_for_travel(
                    personal_id,
                    "Personal Vault",
                    None,
                    true,
                    now_unix_ms(),
                )
            {
                policies.insert(0, policy);
            }
            match mgr.load_state() {
                Ok(state) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::TravelModeLoaded { policies, state },
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to load Travel Mode state", err),
            }
            false
        }
        FeatureViewsCommand::SetVaultTravelSafe {
            vault_id,
            vault_name,
            safe,
        } => {
            let mgr = TravelModeManager::new(vault, travel_mode_state_path());
            if let Err(err) = mgr.ensure_schema() {
                push_store_error(inbox, "Failed to initialize Travel Mode schema", err);
                return false;
            }
            let existing_share_id = mgr
                .list_policies()
                .ok()
                .and_then(|list| list.into_iter().find(|p| p.vault_id == vault_id))
                .and_then(|p| p.share_id);
            match mgr.set_vault_safe_for_travel(
                vault_id,
                &vault_name,
                existing_share_id.as_deref(),
                safe,
                now_unix_ms(),
            ) {
                Ok(policy) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::TravelPolicyUpdated(policy),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to update Travel Mode policy", err),
            }
            false
        }
        FeatureViewsCommand::ToggleTravelMode { enable } => {
            let mgr = TravelModeManager::new(vault, travel_mode_state_path());
            if let Err(err) = mgr.ensure_schema() {
                push_store_error(inbox, "Failed to initialize Travel Mode schema", err);
                return false;
            }
            let now_ms = now_unix_ms();
            if enable {
                let policies = match mgr.list_policies() {
                    Ok(p) => p,
                    Err(err) => {
                        push_store_error(inbox, "Failed to load Travel Mode policies", err);
                        return false;
                    }
                };
                let personal_id = vault.vault_id();
                let base_dir = crate::resolve_mobile_vault_path()
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                let mut managed = Vec::new();
                for p in policies {
                    if p.vault_id == personal_id || p.safe_for_travel {
                        continue;
                    }
                    let Some(db_path) =
                        resolve_managed_local_vault_path(&base_dir, p.vault_id, &p.vault_name)
                    else {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                            message: format!(
                                "Cannot enable Travel Mode: local database replica for '{}' ({}) \
                                 was not found on disk.",
                                p.vault_name, p.vault_id
                            ),
                        }));
                        return false;
                    };
                    managed.push(ManagedLocalVault {
                        vault_id: p.vault_id,
                        vault_name: p.vault_name,
                        db_path,
                        share_id: p.share_id,
                        resync_peers: Vec::new(),
                        virtual_device_endpoint: None,
                        handle: None,
                    });
                }
                match mgr.enable_travel_mode(managed, now_ms).await {
                    Ok(report) => {
                        let summary = format!(
                            "Travel Mode enabled ({} vault(s) purged locally, {} artifact(s) removed; zero CRDT tombstones, zero on-disk inventory)",
                            report.purged_vaults.len(),
                            report.files_removed,
                        );
                        // Keep restore state in unlocked RAM only (zeroized on lock; never written
                        // to plaintext travel-mode.json on disk).
                        let state = TravelModeState {
                            active: true,
                            activated_at_ms: Some(now_ms),
                            purged_vaults: report.purged_vaults,
                        };
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::TravelModeToggled { state, summary },
                        ));
                    }
                    Err(err) => push_store_error(inbox, "Failed to enable Travel Mode", err),
                }
            } else {
                let project_cfg = PrivateBaseProjectConfig::from_env();
                match mgr
                    .disable_travel_mode(&[], now_ms, |rec| {
                        let pb_opts =
                            project_cfg.apply_to_privatebase_options(privatebase::Options::new());
                        VaultOpenOptions::new(&rec.vault_name).with_privatebase_options(pb_opts)
                    })
                    .await
                {
                    Ok(report) => {
                        let state = TravelModeState::default();
                        let summary = format!(
                            "Travel Mode disabled ({} vault(s) restored, {} pending re-sync)",
                            report.restored_vault_ids.len(),
                            report.pending_resync_vault_ids.len(),
                        );
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::TravelModeToggled { state, summary },
                        ));
                    }
                    Err(err) => push_store_error(inbox, "Failed to disable Travel Mode", err),
                }
            }
            false
        }
        FeatureViewsCommand::RefreshEmergencyAccess => {
            let mgr = EmergencyAccessManager::new(vault);
            if let Err(err) = mgr.ensure_schema() {
                push_store_error(inbox, "Failed to initialize Emergency Access schema", err);
                return false;
            }
            let _ = mgr.evaluate_wait_periods(now_unix_ms());
            match mgr.list_grants() {
                Ok(grants) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::EmergencyAccessLoaded(grants),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to load Emergency Access grants", err),
            }
            false
        }
        FeatureViewsCommand::InviteEmergencyGuardian {
            guardian_id,
            label,
            level,
            wait_secs,
        } => {
            let mgr = EmergencyAccessManager::new(vault);
            if let Err(err) = mgr.ensure_schema() {
                push_store_error(inbox, "Failed to initialize Emergency Access schema", err);
                return false;
            }
            match mgr.invite_guardian(&guardian_id, &label, level, wait_secs, now_unix_ms()) {
                Ok(grant) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to invite emergency guardian", err),
            }
            false
        }
        FeatureViewsCommand::ApproveEmergencyGrant { grant_id } => {
            let mgr = EmergencyAccessManager::new(vault);
            match mgr.approve_recovery_request_early(grant_id, now_unix_ms()) {
                Ok(grant) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to approve recovery request", err),
            }
            false
        }
        FeatureViewsCommand::RejectEmergencyGrant { grant_id } => {
            let mgr = EmergencyAccessManager::new(vault);
            match mgr.reject_recovery_request(grant_id, now_unix_ms()) {
                Ok(grant) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to reject recovery request", err),
            }
            false
        }
        FeatureViewsCommand::RevokeEmergencyGrant { grant_id } => {
            let mgr = EmergencyAccessManager::new(vault);
            match mgr.revoke_grant(grant_id, now_unix_ms()) {
                Ok(grant) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to revoke emergency grant", err),
            }
            false
        }
        FeatureViewsCommand::InspectRequestLink { url, password } => {
            match responder::inspect_external_request_link(vault, &url, password.as_ref()).await {
                Ok(prompt) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::RequestLinkInspected(Box::new(prompt)),
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to open Request link", err),
            }
            false
        }
        FeatureViewsCommand::RespondRequestLink {
            url,
            password,
            answers,
        } => {
            match responder::submit_external_request_link(vault, &url, password.as_ref(), answers)
                .await
            {
                Ok(receipt) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::RequestLinkSubmitted {
                            submission_id: receipt.submission_id,
                            submissions_left: receipt.submissions_left,
                        },
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to submit Request answer", err),
            }
            false
        }
        FeatureViewsCommand::DownloadRequestFile {
            submission_id,
            field_name,
            dest_path,
        } => {
            let service = RequestService::new(vault);
            let requests = match service.list() {
                Ok(r) => r,
                Err(err) => {
                    push_store_error(inbox, "Failed to load Requests for file download", err);
                    return false;
                }
            };
            let mut found_bytes: Option<SecretBytes> = None;
            for req in requests {
                if let Ok(subs) = service.list_submissions(req.id)
                    && let Some(sub) = subs.into_iter().find(|s| s.id == submission_id)
                {
                    for ans in sub.answers {
                        if ans.name == field_name
                            && let SubmittedAnswerValue::File { bytes, .. } = ans.value
                        {
                            found_bytes = Some(bytes);
                            break;
                        }
                    }
                    break;
                }
            }
            match found_bytes {
                Some(bytes) => {
                    if let Err(err) = write_export_file_secure(&dest_path, bytes.expose_secret()) {
                        inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                            message: format!("Failed to save submitted file: {err}"),
                        }));
                    } else {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::RequestFileDownloaded {
                                field_name,
                                dest_path,
                            },
                        ));
                    }
                }
                None => {
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: format!(
                            "Submitted file field '{field_name}' could not be located."
                        ),
                    }));
                }
            }
            false
        }
        FeatureViewsCommand::DeleteRequestSubmission { submission_id } => {
            match responder::delete_request_submission_record(vault, &submission_id) {
                Ok(()) => {
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::RequestSubmissionDeleted { submission_id },
                    ));
                }
                Err(err) => push_store_error(inbox, "Failed to delete Request submission", err),
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use arxiph_store::VaultProfile;
    use arxiph_store::shared::{
        PERSONAL_VAULT_DB_NAME, SHARED_VAULT_ALLOWED_TABLES, SHARED_VAULT_ITEM_TABLES, VaultRole,
    };
    use privatebase::roles::Writers;
    use privatebase::sync_engine::share::setup::{
        InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
        detach_share_runtime,
    };
    use privatebase::{LockConfig, Options, QuickstartKeystore};
    use tempfile::TempDir;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn desktop_create_shared_vault_refuses_personal_db_and_allowlists_dedicated_db() {
        let tmp = TempDir::new().expect("tempdir");
        let hub = InMemoryRendezvousHub::new();

        let personal = Arc::new(
            ArxiphVault::open(
                tmp.path().join(PERSONAL_VAULT_DB_NAME),
                VaultOpenOptions::new("Personal")
                    .with_profile(VaultProfile::Desktop)
                    .with_lock_config(LockConfig::off())
                    .with_privatebase_options(
                        Options::new()
                            .database_name("main")
                            .keystore(QuickstartKeystore::InMemoryTest)
                            .key_slot("app-a1-personal")
                            .listen_addr("127.0.0.1:0".parse().expect("loopback"))
                            .lan_discovery(false)
                            .ephemeral(true),
                    ),
            )
            .await
            .expect("open personal.db"),
        );

        let inbox = WorkerInbox::new();
        let mut pending = None;
        let changed = handle_feature_views_command(
            Some(&personal),
            FeatureViewsCommand::CreateSharedVault {
                name: "Should Refuse".to_owned(),
                role: VaultRole::Editor,
            },
            &mut pending,
            &inbox,
        )
        .await;
        assert!(!changed);
        let mut events = Vec::new();
        assert!(inbox.drain_into(&mut events));
        assert!(events.iter().any(|ev| matches!(
            ev,
            WorkerEvent::FeatureViews(FeatureViewsEvent::Error { message })
                if message.contains("personal.db")
        )));
        assert!(!events.iter().any(|ev| matches!(
            ev,
            WorkerEvent::FeatureViews(FeatureViewsEvent::SharedVaultCreated { .. })
        )));
        assert!(personal.privatebase().shares().expect("shares").is_empty());

        let dedicated = Arc::new(
            ArxiphVault::open(
                tmp.path().join("team-desktop.db"),
                VaultOpenOptions::new("Team Desktop")
                    .with_profile(VaultProfile::Desktop)
                    .with_lock_config(LockConfig::off())
                    .with_privatebase_options(
                        Options::new()
                            .database_name("team_desktop")
                            .keystore(QuickstartKeystore::InMemoryTest)
                            .key_slot("app-a1-team")
                            .listen_addr("127.0.0.1:0".parse().expect("loopback"))
                            .lan_discovery(false)
                            .ephemeral(true),
                    ),
            )
            .await
            .expect("open dedicated shared vault"),
        );
        configure_share_setup(
            &dedicated.privatebase().database().expect("db"),
            ShareSetupConfig {
                app_id: [0xC2; 16],
                relay_hint: "relay://app-a1.local:4433".to_owned(),
                handshake_timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
                mailbox_transport: Some(Arc::clone(&hub) as Arc<dyn ShareMailboxTransport>),
                ..ShareSetupConfig::default()
            },
        );

        let inbox2 = WorkerInbox::new();
        let mut pending2 = None;
        let _ = handle_feature_views_command(
            Some(&dedicated),
            FeatureViewsCommand::CreateSharedVault {
                name: "Team Desktop".to_owned(),
                role: VaultRole::Viewer,
            },
            &mut pending2,
            &inbox2,
        )
        .await;
        let mut events2 = Vec::new();
        assert!(inbox2.drain_into(&mut events2));
        let share_id = events2
            .iter()
            .find_map(|ev| match ev {
                WorkerEvent::FeatureViews(FeatureViewsEvent::SharedVaultCreated {
                    share_id,
                    ..
                }) => Some(share_id.clone()),
                _ => None,
            })
            .expect("expected SharedVaultCreated event on dedicated db");

        let perms = dedicated
            .privatebase()
            .permissions(&share_id)
            .expect("permissions");
        let mut expected_tables: Vec<String> = SHARED_VAULT_ALLOWED_TABLES
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        expected_tables.sort();
        assert_eq!(perms.tables, expected_tables);
        assert_eq!(perms.writers.get("vault_meta"), Some(&Writers::Owner));
        for &table in SHARED_VAULT_ITEM_TABLES {
            assert_eq!(perms.writers.get(table), Some(&Writers::Editor));
        }

        detach_share_runtime(&dedicated.privatebase().database().expect("db"));
        if let Ok(v) = Arc::try_unwrap(dedicated) {
            v.close().await;
        }
        if let Ok(v) = Arc::try_unwrap(personal) {
            v.close().await;
        }
    }
}
