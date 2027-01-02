// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Ephemeral Send creation (`SendService::create`, BP-17).

use arxiph_crypto::secret::{ExposeSecret, secret_string};
use privatebase::{
    LinkMode, LinkOptions, LinkReach, LinkStoreConfig, LinkTarget, RevokeLinkOptions, SqlValue,
};

use crate::activity::{ActivityAction, ActivityEvent};
use crate::sends::backend::VdShareLinkBackend;
use crate::sends::payload::{
    build_and_validate_payload, encode_send_payload_json, send_kind_to_str, send_status_to_str,
    validate_link_base_url,
};
use crate::sends::{
    CreateSendRequest, CreatedSend, DEFAULT_SEND_LINK_BASE, SendKind, SendRecord, SendStatus,
};
use crate::util::{local_device_id_string, new_uuid_v7, u64_to_i64_clamped};
use crate::watch::ItemChangeEvent;
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Copies explicitly selected fields/file into ephemeral `send_payloads` (NOT a secret column)
/// and creates a `LinkMode::View` link (`live: false`).
pub(crate) async fn create_send(
    vault: &ArxiphVault,
    backend: &dyn VdShareLinkBackend,
    req: CreateSendRequest,
    now_ms: u64,
) -> Result<CreatedSend, StoreError> {
    vault.ensure_unlocked()?;

    let (payload_doc, resolved_expires_ms) = build_and_validate_payload(&req, now_ms)?;
    let pb = vault.privatebase();
    let explicit_link_base = req
        .link_base
        .as_deref()
        .map(validate_link_base_url)
        .transpose()?;
    let link_base = match explicit_link_base {
        Some(base) => Some(base),
        None => match pb.link_config() {
            Ok(cfg)
                if cfg.hosted_viewer_host.is_some()
                    || cfg.branded_viewer.is_some()
                    || (!cfg.link_base.is_empty()
                        && cfg.link_base != link_core::DEFAULT_LINK_BASE) =>
            {
                None
            }
            _ => Some(DEFAULT_SEND_LINK_BASE.to_owned()),
        },
    };
    let send_id = new_uuid_v7(now_ms)?;
    let payload_id = new_uuid_v7(now_ms)?;
    let send_id_str = send_id.to_string();
    let payload_id_str = payload_id.to_string();

    // Store file attachment as a sealed BlobRef before inserting send_payloads.
    let attachment_ref = if req.kind == SendKind::File {
        if let Some(ref file_bytes) = req.file_bytes {
            let mut blob_ref = pb
                .put_blob(file_bytes.expose_secret())
                .map_err(StoreError::from_privatebase)?;
            blob_ref.name = payload_doc.file_name.clone();
            blob_ref.media_type = payload_doc.file_mime.clone();
            Some(blob_ref)
        } else {
            None
        }
    } else {
        None
    };

    let payload_json = encode_send_payload_json(&payload_doc)?;

    // Insert ephemeral send_payloads row (non-secret table so share_link exports it in rows.json).
    let insert_res = match attachment_ref {
        Some(ref blob_ref) => pb.execute(
            "INSERT INTO send_payloads \
             (id, send_kind, title, payload_json, attachment_ref, hide_sender, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            (
                payload_id_str.as_str(),
                send_kind_to_str(req.kind),
                req.name.as_str(),
                payload_json.as_str(),
                blob_ref.to_value_bytes(),
                req.hide_sender,
                u64_to_i64_clamped(now_ms),
            ),
        ),
        None => pb.execute(
            "INSERT INTO send_payloads \
             (id, send_kind, title, payload_json, hide_sender, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (
                payload_id_str.as_str(),
                send_kind_to_str(req.kind),
                req.name.as_str(),
                payload_json.as_str(),
                req.hide_sender,
                u64_to_i64_clamped(now_ms),
            ),
        ),
    };
    drop(payload_json);
    insert_res.map_err(StoreError::from_privatebase)?;

    let mut extra_warnings = Vec::new();
    let initial_reach = if !req.available_offline {
        LinkReach::Devices
    } else if req.max_opens.is_some() {
        match pb.link_config() {
            Ok(cfg)
                if matches!(
                    cfg.store,
                    LinkStoreConfig::S3(_) | LinkStoreConfig::Custom(_)
                ) =>
            {
                extra_warnings.push(
                    "Configured S3/custom link store does not support atomic open counting; \
                     fell back to device-served reach for max_opens enforcement."
                        .to_owned(),
                );
                LinkReach::Devices
            }
            _ => LinkReach::Auto,
        }
    } else {
        LinkReach::Auto
    };

    let target = LinkTarget::row("send_payloads", payload_id_str.as_str());
    let link_options = LinkOptions {
        mode: LinkMode::View,
        expires: req.expires.clone(),
        password: req.password_mode.clone(),
        max_opens: req.max_opens,
        live: false,
        allow_join: Some(false),
        reach: initial_reach,
        title: Some(req.name.clone()),
        link_base,
    };

    let share_link_res = match backend
        .create_vd_stored_link(target.clone(), link_options.clone())
        .await
    {
        Ok(link) => Ok(link),
        Err(StoreError::Link { code, .. })
            if code == privatebase::error_codes::LINK_MAX_OPENS_NEEDS_DEVICE
                && initial_reach == LinkReach::Auto
                && req.max_opens.is_some() =>
        {
            extra_warnings.push(
                "Offline link store cannot count opens atomically (E7805); \
                 fell back to device-served reach."
                    .to_owned(),
            );
            let mut fallback_opts = link_options;
            fallback_opts.reach = LinkReach::Devices;
            backend.create_vd_stored_link(target, fallback_opts).await
        }
        Err(err) => Err(err),
    };

    let share_link = match share_link_res {
        Ok(link) => link,
        Err(err) => {
            let _ = pb.execute(
                "DELETE FROM send_payloads WHERE id = ?1",
                [payload_id_str.as_str()],
            );
            return Err(err);
        }
    };

    let effective_expires_at_ms = share_link.expires_at_ms.or(resolved_expires_ms);

    let mut cols: Vec<&'static str> = vec![
        "id",
        "payload_id",
        "pb_link_id",
        "name",
        "send_kind",
        "status",
        "opens",
        "created_at_ms",
    ];
    let mut vals: Vec<SqlValue> = vec![
        SqlValue::Text(send_id_str.clone()),
        SqlValue::Text(payload_id_str.clone()),
        SqlValue::Text(share_link.id.clone()),
        SqlValue::Text(req.name.clone()),
        SqlValue::Text(send_kind_to_str(req.kind).to_owned()),
        SqlValue::Text(send_status_to_str(SendStatus::Active).to_owned()),
        SqlValue::Integer(u64_to_i64_clamped(share_link.opens)),
        SqlValue::Integer(u64_to_i64_clamped(now_ms)),
    ];
    if let Some(source_id) = req.source_item_id {
        cols.push("source_item_id");
        vals.push(SqlValue::Text(source_id.to_string()));
    }
    if let Some(max_opens) = req.max_opens {
        cols.push("max_opens");
        vals.push(SqlValue::Integer(i64::from(max_opens)));
    }
    if let Some(exp) = effective_expires_at_ms {
        cols.push("expires_at_ms");
        vals.push(SqlValue::Integer(u64_to_i64_clamped(exp)));
    }

    let placeholders = (1..=cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let insert_send_sql = format!(
        "INSERT INTO sends ({}) VALUES ({placeholders})",
        cols.join(", ")
    );
    if let Err(err) = pb.execute(&insert_send_sql, vals) {
        let _ = backend
            .revoke_vd_stored_link(&share_link.id, RevokeLinkOptions::default())
            .await;
        let _ = pb.execute(
            "DELETE FROM send_payloads WHERE id = ?1",
            [payload_id_str.as_str()],
        );
        return Err(StoreError::from_privatebase(err));
    }

    if let Ok(event_id) = new_uuid_v7(now_ms) {
        let actor_device_id = local_device_id_string(pb);
        let detail_json = serde_json::json!({
            "send_id": send_id_str,
            "pb_link_id": share_link.id,
            "kind": send_kind_to_str(req.kind),
        })
        .to_string();
        let event = ActivityEvent {
            id: event_id,
            item_id: req.source_item_id,
            action: ActivityAction::SendCreated,
            actor_device_id,
            detail_json,
            occurred_at_ms: now_ms,
        };
        let _ = vault.record_activity(&event).await;
    }

    let mut warnings = share_link.warnings;
    warnings.extend(extra_warnings);

    let record = SendRecord {
        id: send_id,
        payload_id,
        pb_link_id: share_link.id,
        source_item_id: req.source_item_id,
        name: req.name,
        kind: req.kind,
        status: SendStatus::Active,
        max_opens: req.max_opens,
        opens: u32::try_from(share_link.opens).unwrap_or(u32::MAX),
        expires_at_ms: effective_expires_at_ms,
        created_at_ms: now_ms,
        revoked_at_ms: None,
    };

    vault.notify_change(ItemChangeEvent::SendsChanged);

    Ok(CreatedSend {
        record,
        url: secret_string(share_link.url),
        generated_password: share_link.password.map(secret_string),
        availability: share_link.availability,
        warnings,
    })
}
