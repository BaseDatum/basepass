// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Joining an account from a scanned (or pasted) offline LAN pairing code in **Scan Device
//! Invite**: dial the showing device, show the 6-digit confirmation code both devices display,
//! and once the showing device confirms, open the vault with the joined credentials (Private
//! Base saves them beside the vault) and start syncing.
//!
//! The wait for confirmation runs on its own task so the worker keeps serving the UI; progress
//! comes back through the worker loopback ([`WorkerCommand::LanJoinProgress`]).

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arxiph_store::ArxiphVault;
use arxiph_store::invite_transfer::{ScanPhase, ScanStatus};
use privatebase::{LanPairingAcceptResult, LanPairingEnrolCanceller};
use tokio::sync::mpsc;

use super::{
    VaultOpenOptions, WorkerCommand, WorkerEvent, WorkerInbox, WorkerState, adopt_joined_vault,
    failed_scan_status, local_vault_privatebase_options, release_first_run_placeholder,
};

/// `true` when `payload` is an offline LAN pairing code rather than a device invite frame.
pub(super) fn is_lan_pairing_payload(payload: &[u8]) -> bool {
    std::str::from_utf8(payload).is_ok_and(|s| {
        s.trim_start()
            .starts_with(arxiph_core::contact_qr::LAN_PAIR_PREFIX)
    })
}

/// A LAN join waiting on the showing device.
pub(super) struct LanJoinTask {
    task: tokio::task::JoinHandle<()>,
    canceller: Arc<Mutex<Option<LanPairingEnrolCanceller>>>,
    /// Where the vault is created once the showing device confirms (`None`: this device's
    /// first-run vault path, onboarding).
    join_path: Option<PathBuf>,
}

impl LanJoinTask {
    fn cancel(self) {
        let canceller = self.canceller.lock().ok().and_then(|mut slot| slot.take());
        if let Some(canceller) = canceller {
            canceller.cancel();
        } else {
            // Still dialling: dropping the request closes the connection.
            self.task.abort();
        }
    }
}

/// Progress of a LAN join, sent back to the worker.
pub enum LanJoinProgress {
    /// Both devices now show this code; waiting for confirmation on the showing device.
    Code(String),
    /// The showing device confirmed (credentials inside) or the attempt failed.
    Finished(Result<Box<LanPairingAcceptResult>, String>),
}

impl fmt::Debug for LanJoinProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code(_) => f.write_str("Code(..)"),
            Self::Finished(Ok(_)) => f.write_str("Finished(Ok(..))"),
            Self::Finished(Err(_)) => f.write_str("Finished(Err(..))"),
        }
    }
}

/// Shown when a scanned or pasted Wi-Fi pairing code cannot be decoded.
pub const INVALID_CODE: &str =
    "This Wi-Fi pairing code can't be read. Show a new one on your other device.";

/// Plain message for a failed LAN join.
fn failure_message(err: &arxiph_store::StoreError) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("expired") {
        "This pairing code has expired. Show a new one on your other device.".to_owned()
    } else if lower.contains("invalid pairing payload") {
        INVALID_CODE.to_owned()
    } else if lower.contains("enroldevice") || lower.contains("requires an") {
        "This Wi-Fi pairing code is not for adding a device.".to_owned()
    } else if lower.contains("cancel") || lower.contains("declin") || lower.contains("reject") {
        "Pairing was cancelled or declined on the other device.".to_owned()
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "Your other device did not confirm in time. Try again.".to_owned()
    } else {
        format!("Could not pair over Wi-Fi: {raw}")
    }
}

/// Start a LAN join for `payload` (ignored while one is already running: the camera keeps
/// seeing the same code).
pub(super) fn begin(
    state: &mut WorkerState,
    payload: String,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    if state.lan_join.is_some() {
        return;
    }
    state.invite_scan = None;
    state.last_scan_status = None;
    let canceller = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&canceller);
    let loopback = cmd_tx.clone();
    let task = tokio::spawn(async move {
        let send = |p| {
            let _ = loopback.send(WorkerCommand::LanJoinProgress(p));
        };
        let pending = match ArxiphVault::begin_lan_join(&payload, None).await {
            Ok(pending) => pending,
            Err(err) => {
                send(LanJoinProgress::Finished(Err(failure_message(&err))));
                return;
            }
        };
        if let Ok(mut s) = slot.lock() {
            *s = Some(pending.canceller());
        }
        send(LanJoinProgress::Code(
            pending.confirmation_code().to_owned(),
        ));
        let outcome = pending
            .complete()
            .await
            .map(Box::new)
            .map_err(|e| failure_message(&arxiph_store::StoreError::from_privatebase(e)));
        send(LanJoinProgress::Finished(outcome));
    });
    state.lan_join = Some(LanJoinTask {
        task,
        canceller,
        join_path: state.invite_scan_join_path.take(),
    });
}

/// Withdraw a running LAN join (Cancel pressed or the scan closed).
pub(super) fn cancel(state: &mut WorkerState) {
    if let Some(join) = state.lan_join.take() {
        join.cancel();
    }
}

fn publish_failure(inbox: &WorkerInbox, message: String) {
    let failed = failed_scan_status(message);
    crate::mobile_bridge::notify_invite_scan(&failed);
    inbox.push(WorkerEvent::InviteScanUpdate(failed));
}

/// Apply one [`LanJoinProgress`] from the join task.
pub(super) async fn on_progress(
    state: &mut WorkerState,
    progress: LanJoinProgress,
    inbox: &WorkerInbox,
) {
    if state.lan_join.is_none() {
        // Cancelled meanwhile.
        return;
    }
    match progress {
        LanJoinProgress::Code(code) => {
            // The native camera sheet closes on "joining" so the code shows in the app.
            crate::mobile_bridge::notify_invite_scan(&ScanStatus {
                phase: ScanPhase::Ready,
                ..ScanStatus::default()
            });
            inbox.push(WorkerEvent::LanJoinCode(code));
        }
        LanJoinProgress::Finished(Err(message)) => {
            state.lan_join = None;
            publish_failure(inbox, message);
        }
        LanJoinProgress::Finished(Ok(result)) => {
            let join_path = state.lan_join.take().and_then(|j| j.join_path);
            if let Err(message) = open_joined(state, join_path, &result, inbox).await {
                publish_failure(inbox, message);
            }
        }
    }
}

async fn open_joined(
    state: &mut WorkerState,
    join_path: Option<PathBuf>,
    result: &LanPairingAcceptResult,
    inbox: &WorkerInbox,
) -> Result<(), String> {
    let (path, completes_onboarding) = match join_path {
        Some(path) => (crate::next_available_vault_path(&path), false),
        None => {
            let Some(path) = state.vault_path.clone() else {
                return Err("No local vault path is configured.".to_owned());
            };
            if !release_first_run_placeholder(state, &path).await {
                return Err(
                    "This device already holds a vault, so joining another account here would replace it."
                        .to_owned(),
                );
            }
            (path, true)
        }
    };
    let open_opts = VaultOpenOptions::new(state.vault_name.clone())
        .with_profile(state.vault_profile)
        .with_privatebase_options(local_vault_privatebase_options(state));
    let joined = ArxiphVault::open_lan_joined(&path, result, open_opts)
        .await
        .map_err(|err| format!("Could not open the joined vault: {err}"))?;
    adopt_joined_vault(state, path, joined, completes_onboarding, inbox)
        .map_err(|err| format!("Could not open the joined vault: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lan_pairing_codes_take_the_lan_path() {
        assert!(is_lan_pairing_payload(
            b"privatebase-lan-pair://v1/AQIDBAUGBwgJCgsMDQ4PEBESExQ"
        ));
        assert!(is_lan_pairing_payload(b"  privatebase-lan-pair://v1/AQID"));
        assert!(!is_lan_pairing_payload(b"privatebase-pair://v1/f/1/2/abc"));
        assert!(!is_lan_pairing_payload(&[0xff, 0x00, 0x01]));
    }

    #[test]
    fn failures_read_plainly() {
        use arxiph_store::StoreError;
        let expired = StoreError::Validation("pairing code expired at unix 5".to_owned());
        assert_eq!(
            failure_message(&expired),
            "This pairing code has expired. Show a new one on your other device."
        );
        let wrong = StoreError::Validation(
            "accept_lan_pairing_enrol requires an EnrolDevice pairing payload".to_owned(),
        );
        assert_eq!(
            failure_message(&wrong),
            "This Wi-Fi pairing code is not for adding a device."
        );
    }
}
