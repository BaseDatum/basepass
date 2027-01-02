// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sync, device linking, bounded background catch-up (`sync_for_at_most`), encrypted push wake,
//! and park-while-locked helpers backing [`crate::FfiVaultHandle`] (Seam §4.7).
//!
//! Pure Rust, `#![deny(unsafe_code)]`, zero custom crypto or hand-rolled transport logic: every
//! operation delegates directly to `ArxiphVault` and `privatebase` SDK primitives.

#[cfg(feature = "sync")]
use std::time::Duration;

use arxiph_store::ArxiphVault;
#[cfg(feature = "sync")]
use arxiph_store::{PrivateBaseProjectConfig, VaultOpenOptions, VaultProfile, VaultSyncSummary};
#[cfg(feature = "sync")]
use privatebase::{ApnsEnvironment, DeviceWakeChannel, Options, Wake, WakeOutcomeKind};

#[cfg(feature = "sync")]
use crate::adapters::registered_platform_key_store;
#[cfg(feature = "sync")]
use crate::config::FfiClientConfig;
use crate::error::FfiError;
#[cfg(feature = "sync")]
use crate::error::map_privatebase_code;
#[cfg(feature = "sync")]
use crate::types::{FfiSyncStatus, FfiSyncWindowReport, FfiWakeConfig};

#[cfg(not(feature = "sync"))]
pub(crate) fn sync_disabled_error() -> FfiError {
    FfiError::Platform {
        detail: "network sync is disabled in the local-vault AutoFill build; compile arxiph-ffi with --features sync for full mobile sync".to_owned(),
    }
}

/// Construct mobile [`VaultOpenOptions`] with background sync enabled using `config`.
#[cfg(feature = "sync")]
pub(crate) fn build_mobile_synced_open_options(
    vault_name: String,
    config: &FfiClientConfig,
) -> VaultOpenOptions {
    let lock_config = arxiph_store::default_lock_config();

    let privatebase_options = Options {
        // Must match arxiph-app's vault worker (`LOCAL_VAULT_DATABASE_NAME`): Private Base
        // derives the OS-keystore key slot from `(path, database_name)`.
        database_name: arxiph_store::LOCAL_VAULT_DATABASE_NAME.to_owned(),
        lan_discovery: true,
        network_enabled: true,
        relay_presence_discovery: true,
        wake: Wake::Auto,
        // Opt-in only: the host registers an iCloud Keychain recovery key store solely when the
        // owner enabled it; nothing is auto-restored from a synced platform key by default.
        platform_key_store: registered_platform_key_store(),
        ..Options::default()
    };

    let project_cfg = PrivateBaseProjectConfig::from(config.clone());
    let privatebase_options = project_cfg.apply_to_privatebase_options(privatebase_options);

    VaultOpenOptions {
        profile: VaultProfile::Mobile,
        vault_name,
        lock_config,
        privatebase_options,
        ..VaultOpenOptions::default()
    }
}

/// Convert a [`VaultSyncSummary`] to [`FfiSyncStatus`].
#[cfg(feature = "sync")]
#[must_use]
pub(crate) fn map_sync_status(summary: &VaultSyncSummary) -> FfiSyncStatus {
    FfiSyncStatus {
        connected_peers: u32::try_from(summary.connected_peers).unwrap_or(u32::MAX),
        is_stuck: summary.is_stuck,
        fully_synced: summary.fully_synced,
        parked_changes: summary.parked_updates,
        active_conditions: u32::try_from(summary.blocking_conditions.len()).unwrap_or(u32::MAX),
    }
}

/// Convert a Private Base [`privatebase::SyncWindowReport`] to [`FfiSyncWindowReport`].
#[cfg(feature = "sync")]
#[must_use]
pub(crate) fn map_sync_window_report(report: privatebase::SyncWindowReport) -> FfiSyncWindowReport {
    FfiSyncWindowReport {
        completed: report.completed,
        budget_exhausted: report.budget_exhausted,
        resumed: report.resumed,
        records_sent: report.records_sent,
        records_received: report.records_received,
        elapsed_ms: report.elapsed_ms,
        last_error: report.last_error,
    }
}

/// Run a bounded, resumable background sync window on `vault` for at most `max_ms` milliseconds.
#[cfg(feature = "sync")]
pub(crate) async fn run_sync_for_at_most_ms(
    vault: &ArxiphVault,
    max_ms: u64,
) -> Result<FfiSyncWindowReport, FfiError> {
    if max_ms == 0 {
        return Err(FfiError::Platform {
            detail: "sync_for_at_most_ms requires max_ms >= 1".to_owned(),
        });
    }
    let report = vault
        .privatebase()
        .sync_for_at_most(Duration::from_millis(max_ms))
        .await
        .map_err(|err| map_privatebase_code(privatebase::error_code(&err), err.to_string()))?;
    Ok(map_sync_window_report(report))
}

/// Configure encrypted push wake-up (`APNs`, `FCM`, `UnifiedPush`, or `Off`) on `vault` and the
/// process-wide Private Base wake hub.
#[cfg(feature = "sync")]
pub(crate) fn configure_vault_push_wake(
    vault: &ArxiphVault,
    cfg: FfiWakeConfig,
) -> Result<(), FfiError> {
    let channel_kind = cfg.channel.trim().to_ascii_lowercase();
    let pb = vault.privatebase();

    match channel_kind.as_str() {
        "off" | "disabled" | "none" => {
            privatebase::wake::clear_device_channel();
            pb.set_wake(Wake::Off).map_err(|err| {
                map_privatebase_code(privatebase::error_code(&err), err.to_string())
            })?;
            Ok(())
        }
        "apns" => {
            let token_bytes = decode_apns_token_bytes(&cfg.token)?;
            let bundle_id = cfg.bundle_or_package.trim().to_owned();
            let environment = if cfg.apns_sandbox {
                ApnsEnvironment::Sandbox
            } else {
                ApnsEnvironment::Production
            };
            let channel = DeviceWakeChannel::Apns {
                token: token_bytes,
                bundle_id,
                environment,
            };
            register_wake_channel(pb, channel)
        }
        "fcm" => {
            let token = cfg.token.trim().to_owned();
            let package_name = cfg.bundle_or_package.trim().to_owned();
            let channel = DeviceWakeChannel::Fcm {
                token,
                package_name,
            };
            register_wake_channel(pb, channel)
        }
        "unified_push" | "unifiedpush" => {
            let endpoint = cfg.bundle_or_package.trim().to_owned();
            if endpoint.is_empty() {
                return Err(FfiError::Platform {
                    detail:
                        "unified_push requires an HTTPS distributor endpoint in bundle_or_package"
                            .to_owned(),
                });
            }
            let (p256dh, auth) = parse_webpush_key_pair(&cfg.token)?;
            let channel = DeviceWakeChannel::UnifiedPush {
                endpoint,
                p256dh,
                auth,
            };
            register_wake_channel(pb, channel)
        }
        other => Err(FfiError::Platform {
            detail: format!(
                "unsupported push wake channel '{other}' (expected apns, fcm, unified_push, or off)"
            ),
        }),
    }
}

#[cfg(feature = "sync")]
fn register_wake_channel(
    pb: &privatebase::PrivateBase,
    channel: DeviceWakeChannel,
) -> Result<(), FfiError> {
    pb.set_wake(Wake::Auto)
        .map_err(|err| map_privatebase_code(privatebase::error_code(&err), err.to_string()))?;
    privatebase::wake::set_device_channel(channel.clone())
        .map_err(|err| map_privatebase_code(privatebase::error_code(&err), err.to_string()))?;
    // Best-effort per-DB override when WakeEngine is already attached; ignore NotConfigured if
    // the vault is currently locked/detached because the global hub retains the registration.
    if let Err(err) = pb.set_wake_device_channel(Some(channel)) {
        let code = privatebase::error_code(&err);
        if code != 7710 {
            return Err(map_privatebase_code(code, err.to_string()));
        }
    }
    Ok(())
}

/// Extract a 77-byte encrypted Private Base wake envelope from an APNs `userInfo` or FCM `data`
/// JSON payload and dispatch it through `PrivateBase::handle_wake`.
///
/// Returns `Ok(true)` if the wake synced new data (`Synced` / `PartiallySynced`), `Ok(false)` if
/// the payload was not a Private Base wake or produced no new data / was locked.
#[cfg(feature = "sync")]
pub(crate) async fn handle_vault_push_wake_json(
    vault: &ArxiphVault,
    payload_json: &str,
) -> Result<bool, FfiError> {
    let Some(raw_envelope) = privatebase::wake::extract_payload(payload_json) else {
        return Ok(false);
    };
    let outcome = vault.privatebase().handle_wake(&raw_envelope).await;
    Ok(matches!(
        outcome.kind,
        WakeOutcomeKind::Synced | WakeOutcomeKind::PartiallySynced
    ))
}

/// Read the current count of raw sealed batches parked while the vault is locked.
pub(crate) fn vault_park_status_count(vault: &ArxiphVault) -> Result<u64, FfiError> {
    Ok(vault.park_status().parked_count)
}

/// Decode an APNs device token string (hex-encoded bytes from Apple's `didRegisterForRemoteNotifications`)
/// into raw token bytes (`32..=100` bytes).
#[allow(dead_code)]
fn decode_apns_token_bytes(raw: &str) -> Result<Vec<u8>, FfiError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '<' && *c != '>')
        .collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err(FfiError::Platform {
            detail: "APNs device token must be an even-length hexadecimal string".to_owned(),
        });
    }
    let bytes = decode_hex(&cleaned)?;
    if !(32..=100).contains(&bytes.len()) {
        return Err(FfiError::Platform {
            detail: format!(
                "APNs device token length {} bytes is outside valid range 32..=100",
                bytes.len()
            ),
        });
    }
    Ok(bytes)
}

/// Parse `<hex_p256dh>:<hex_auth>` for UnifiedPush (`65`-byte uncompressed P-256 + `16`-byte auth).
#[allow(dead_code)]
fn parse_webpush_key_pair(raw: &str) -> Result<(Vec<u8>, Vec<u8>), FfiError> {
    let Some((p256dh_hex, auth_hex)) = raw.trim().split_once(':') else {
        return Err(FfiError::Platform {
            detail: "unified_push token must be formatted as '<hex_p256dh>:<hex_auth>'".to_owned(),
        });
    };
    let p256dh = decode_hex(p256dh_hex.trim())?;
    let auth = decode_hex(auth_hex.trim())?;
    if p256dh.len() != 65 || p256dh.first().copied() != Some(0x04) {
        return Err(FfiError::Platform {
            detail: "unified_push p256dh key must be 65 bytes starting with 0x04".to_owned(),
        });
    }
    if auth.len() != 16 {
        return Err(FfiError::Platform {
            detail: format!(
                "unified_push auth secret must be 16 bytes, got {}",
                auth.len()
            ),
        });
    }
    Ok((p256dh, auth))
}

#[allow(dead_code)]
fn decode_hex(input: &str) -> Result<Vec<u8>, FfiError> {
    if input.len() % 2 != 0 {
        return Err(FfiError::Platform {
            detail: "hex string must have even length".to_owned(),
        });
    }
    let raw = input.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) {
        let hi = hex_nibble(raw[i])?;
        let lo = hex_nibble(raw[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[allow(dead_code)]
fn hex_nibble(byte: u8) -> Result<u8, FfiError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(FfiError::Platform {
            detail: "invalid hexadecimal character in push wake token".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sync")]
    #[test]
    fn synced_mobile_open_turns_lan_discovery_on() {
        let opts = build_mobile_synced_open_options(
            "Personal".to_owned(),
            &crate::config::FfiClientConfig::default(),
        );
        assert!(opts.privatebase_options.lan_discovery);
        assert!(opts.privatebase_options.network_enabled);
    }

    #[test]
    fn apns_token_decoder_handles_hex_and_rejects_invalid_lengths() {
        let hex32 = "aa".repeat(32);
        let decoded = decode_apns_token_bytes(&hex32).expect("32-byte APNs token decodes");
        assert_eq!(decoded, vec![0xAA; 32]);

        let bracketed = format!("<{hex32}>");
        assert_eq!(
            decode_apns_token_bytes(&bracketed).expect("bracketed APNs token decodes"),
            vec![0xAA; 32]
        );

        assert!(decode_apns_token_bytes("aa").is_err());
        assert!(decode_apns_token_bytes("zz".repeat(32).as_str()).is_err());
    }

    #[test]
    fn webpush_key_pair_parser_validates_lengths_and_prefix() {
        let mut p256dh = vec![0x04];
        p256dh.extend_from_slice(&[0x11; 64]);
        let p256dh_hex: String = p256dh.iter().map(|b| format!("{b:02x}")).collect();
        let auth_hex = "22".repeat(16);
        let combined = format!("{p256dh_hex}:{auth_hex}");

        let (parsed_key, parsed_auth) =
            parse_webpush_key_pair(&combined).expect("valid webpush key pair");
        assert_eq!(parsed_key, p256dh);
        assert_eq!(parsed_auth, vec![0x22; 16]);

        assert!(parse_webpush_key_pair("missing-colon").is_err());
        assert!(parse_webpush_key_pair(&format!("{}:{auth_hex}", "00".repeat(65))).is_err());
    }
}

#[cfg(all(test, feature = "sync"))]
mod recovery_platform_key_tests {
    use super::*;

    #[test]
    fn platform_key_auto_restore_is_off_by_default() {
        // Nothing is registered unless the host explicitly opts in, so a synced vault never
        // restores (or escrows) its key through the iCloud Keychain platform key store.
        assert!(registered_platform_key_store().is_none());
        let opts =
            build_mobile_synced_open_options("Personal".to_owned(), &FfiClientConfig::default());
        assert!(opts.privatebase_options.platform_key_store.is_none());
        assert!(opts.lock_config.enabled, "app lock is always enabled");
        assert!(opts.lock_config.lock_on_background);
    }
}
