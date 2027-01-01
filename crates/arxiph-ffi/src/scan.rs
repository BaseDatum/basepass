// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Camera-scanned device invite for non-Rune mobile hosts (Android `MainActivity`).
//!
//! Wraps [`arxiph_store::invite_transfer::InviteScanSession`]: the host feeds every QR result
//! from its camera (ML Kit `Barcode.rawBytes` / `rawValue`) into [`FfiInviteScanner::submit_camera`],
//! renders [`FfiScanStatus`] (progress, back-channel state, SAS words), and once the phase is
//! [`FfiScanPhase::Ready`] takes the invite with [`FfiInviteScanner::take_invite`] and joins with
//! the existing `FfiVaultHandle::join_mobile`. The back-channel to the desktop runs on a small
//! dedicated Tokio runtime owned by the scanner and stops when it is dropped or cancelled.

// UniFFI 0.31 `#[derive(uniffi::Record)]`, `#[derive(uniffi::Enum)]`, `#[derive(uniffi::Object)]`
// and `#[uniffi::export]` expand to sibling `unsafe impl` items; no handwritten `unsafe` here.
#![allow(unsafe_code)]

use std::sync::{Arc, Mutex};

use arxiph_store::invite_transfer::{InviteScanSession, LinkState, ScanPhase, ScanStatus};

use crate::error::FfiError;

/// Phase of a camera invite scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiScanPhase {
    /// Collecting frames.
    Scanning,
    /// Invite verified; compare [`FfiScanStatus::sas_words`] with the other device and confirm there.
    AwaitingConfirmation,
    /// The invite is ready; call [`FfiInviteScanner::take_invite`] and join.
    Ready,
    /// The scan failed; see [`FfiScanStatus::message`].
    Failed,
}

/// Back-channel state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiScanLink {
    /// No animated frame decoded yet, or connecting.
    Connecting,
    /// The other device shows live progress.
    Connected,
    /// The other device could not be reached; see [`FfiScanStatus::message`].
    Unavailable,
}

/// Snapshot of a camera invite scan.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiScanStatus {
    /// Fragments recovered so far.
    pub recovered: u32,
    /// Total fragments (`0` before the first frame).
    pub total: u32,
    /// Overall phase.
    pub phase: FfiScanPhase,
    /// Back-channel state.
    pub link: FfiScanLink,
    /// The four SAS words (empty until verified).
    pub sas_words: Vec<String>,
    /// Failure or link message, when any.
    pub message: Option<String>,
}

impl From<&ScanStatus> for FfiScanStatus {
    fn from(s: &ScanStatus) -> Self {
        let (link, link_msg) = match &s.link {
            LinkState::Idle | LinkState::Connecting => (FfiScanLink::Connecting, None),
            LinkState::Connected => (FfiScanLink::Connected, None),
            LinkState::Unavailable(m) => (FfiScanLink::Unavailable, Some(m.clone())),
        };
        let (phase, sas_words, message) = match &s.phase {
            ScanPhase::Scanning => (FfiScanPhase::Scanning, Vec::new(), link_msg),
            ScanPhase::AwaitingConfirmation { words } => {
                (FfiScanPhase::AwaitingConfirmation, words.to_vec(), link_msg)
            }
            ScanPhase::Ready => (FfiScanPhase::Ready, Vec::new(), None),
            ScanPhase::Failed(m) => (FfiScanPhase::Failed, Vec::new(), Some(m.clone())),
        };
        Self {
            recovered: u32::try_from(s.recovered).unwrap_or(u32::MAX),
            total: u32::try_from(s.total).unwrap_or(u32::MAX),
            phase,
            link,
            sas_words,
            message,
        }
    }
}

/// Camera invite scanner session exported to Kotlin.
#[derive(uniffi::Object)]
pub struct FfiInviteScanner {
    runtime: tokio::runtime::Runtime,
    session: Arc<Mutex<InviteScanSession>>,
}

impl std::fmt::Debug for FfiInviteScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiInviteScanner").finish_non_exhaustive()
    }
}

fn poisoned() -> FfiError {
    FfiError::Internal {
        detail: "invite scanner state poisoned".to_owned(),
    }
}

#[uniffi::export]
impl FfiInviteScanner {
    /// Start a scan session; `relay_endpoint` is the project relay (from `FfiClientConfig`).
    #[uniffi::constructor]
    pub fn new(relay_endpoint: Option<String>) -> Result<Arc<Self>, FfiError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("arxiph-invite-scan")
            .enable_all()
            .build()
            .map_err(|e| FfiError::Platform {
                detail: format!("failed to start invite scan runtime: {e}"),
            })?;
        Ok(Arc::new(Self {
            runtime,
            session: Arc::new(Mutex::new(InviteScanSession::new(relay_endpoint))),
        }))
    }

    /// Feed one camera result: `raw_bytes` (ML Kit `getRawBytes()`, which may be either decoded
    /// payload bytes or raw QR codewords) and/or `text` (`getRawValue()`). Non-invite codes and
    /// stale frames are ignored and simply return the current status.
    pub fn submit_camera(
        &self,
        raw_bytes: Option<Vec<u8>>,
        text: Option<String>,
    ) -> Result<FfiScanStatus, FfiError> {
        let _guard = self.runtime.enter();
        let mut session = self.session.lock().map_err(|_| poisoned())?;
        let mut accepted = false;
        if let Some(bytes) = raw_bytes.as_deref().filter(|b| !b.is_empty()) {
            accepted = session.submit_camera_bytes(bytes, None).is_ok();
        }
        if !accepted && let Some(t) = text.as_deref().filter(|t| !t.trim().is_empty()) {
            let _ = session.submit(t.as_bytes());
        }
        self.forward_link_events(&mut session);
        Ok(FfiScanStatus::from(session.status()))
    }

    /// Join with a pasted invite code (desktop **Copy Invite**, `privatebase-pair://` URI, …).
    pub fn submit_pasted(&self, text: String) -> Result<FfiScanStatus, FfiError> {
        let _guard = self.runtime.enter();
        let mut session = self.session.lock().map_err(|_| poisoned())?;
        session
            .submit(text.as_bytes())
            .map_err(|e| FfiError::InvalidCredentials {
                detail: e.to_string(),
            })?;
        Ok(FfiScanStatus::from(session.status()))
    }

    /// Current status (back-channel events are applied in the background).
    pub fn status(&self) -> Result<FfiScanStatus, FfiError> {
        let session = self.session.lock().map_err(|_| poisoned())?;
        Ok(FfiScanStatus::from(session.status()))
    }

    /// Take the decrypted invite once the phase is [`FfiScanPhase::Ready`] (returns it once).
    pub fn take_invite(&self) -> Result<Option<String>, FfiError> {
        let mut session = self.session.lock().map_err(|_| poisoned())?;
        Ok(session.take_token().map(|t| t.to_string()))
    }

    /// Abandon the scan and tell the other device.
    pub fn cancel(&self) -> Result<(), FfiError> {
        let _guard = self.runtime.enter();
        let mut session = self.session.lock().map_err(|_| poisoned())?;
        *session = InviteScanSession::default();
        Ok(())
    }
}

impl FfiInviteScanner {
    fn forward_link_events(&self, session: &mut InviteScanSession) {
        if let Some(mut events) = session.take_link_events() {
            let shared = Arc::clone(&self.session);
            self.runtime.spawn(async move {
                while let Some(ev) = events.recv().await {
                    match shared.lock() {
                        Ok(mut s) => {
                            let _ = s.on_link_event(ev);
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    }
}

impl Drop for FfiInviteScanner {
    fn drop(&mut self) {
        let _guard = self.runtime.enter();
        if let Ok(mut s) = self.session.lock() {
            *s = InviteScanSession::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn sample_token() -> String {
        URL_SAFE_NO_PAD.encode((0..900u32).map(|i| (i % 251) as u8).collect::<Vec<_>>())
    }

    #[test]
    fn pasted_and_text_tokens_become_ready_once() {
        let tok = sample_token();
        let scanner = FfiInviteScanner::new(None).unwrap();
        let status = scanner
            .submit_pasted(format!("privatebase-pair://v1/{tok}"))
            .unwrap();
        assert_eq!(status.phase, FfiScanPhase::Ready);
        assert_eq!(
            scanner.take_invite().unwrap().as_deref(),
            Some(tok.as_str())
        );
        assert_eq!(scanner.take_invite().unwrap(), None);
    }

    #[test]
    fn camera_codeword_streams_are_decoded_without_a_version() {
        // Byte-mode codewords for a v20-band symbol carrying a text token.
        let tok = sample_token();
        let data = tok.as_bytes();
        let mut bits: Vec<bool> = Vec::new();
        let mut put = |v: u32, n: usize| {
            for i in (0..n).rev() {
                bits.push((v >> i) & 1 == 1);
            }
        };
        put(0b0100, 4);
        put(u32::try_from(data.len()).unwrap(), 16);
        for b in data {
            put(u32::from(*b), 8);
        }
        put(0, 4);
        let mut codewords = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            if *bit {
                codewords[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        let scanner = FfiInviteScanner::new(None).unwrap();
        let status = scanner.submit_camera(Some(codewords), None).unwrap();
        assert_eq!(status.phase, FfiScanPhase::Ready);
        assert_eq!(
            scanner.take_invite().unwrap().as_deref(),
            Some(tok.as_str())
        );
    }

    #[test]
    fn a_lan_pairing_qr_is_named_instead_of_ignored() {
        let scanner = FfiInviteScanner::new(None).unwrap();
        let status = scanner
            .submit_camera(
                None,
                Some("privatebase-lan-pair://v1/AQIDBAUGBwgJCgsMDQ4PEBESExQ".to_owned()),
            )
            .unwrap();
        assert_eq!(status.phase, FfiScanPhase::Failed);
        assert_eq!(
            status.message.as_deref(),
            Some("This is a Wi-Fi pairing code, not a device invite.")
        );
        assert_eq!(scanner.take_invite().unwrap(), None);
    }

    #[test]
    fn unrelated_codes_are_ignored() {
        let scanner = FfiInviteScanner::new(None).unwrap();
        let status = scanner
            .submit_camera(None, Some("https://example.com".to_owned()))
            .unwrap();
        assert_eq!(status.phase, FfiScanPhase::Scanning);
        assert_eq!(status.total, 0);
    }
}
