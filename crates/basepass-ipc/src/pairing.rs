// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum X-Wing pairing ceremony state machines (sans-I/O, `wasm32`-clean).
//!
//! Flow:
//! 1. Client calls [`ClientPairing::start`] -> sends [`WirePayload::PairStart`] carrying a
//!    fresh ephemeral X-Wing encapsulation key (`alg_id = 0x01`).
//! 2. Server calls [`ServerPairing::handle_start`] -> encapsulates a shared secret to the
//!    client's X-Wing key, derives a 256-bit `PairingKey` and a 6-digit SAS [`PairingCode`],
//!    sends [`WirePayload::PairChallenge`], and displays the code in the desktop UI.
//! 3. Client calls [`ClientPairing::handle_challenge`] -> decapsulates (rejecting
//!    non-contributory X25519 points), verifies `server_mac`, derives the identical
//!    [`PairingCode`] to show the user, and sends [`WirePayload::PairConfirm`].
//! 4. Desktop user confirms the code -> desktop calls [`ServerPairing::approve`].
//! 5. Server calls [`ServerPairing::handle_confirm`] -> checks approval + TTL + constant-time
//!    `client_mac`, returns [`PairedClientRecord`] to pin in the vault, and emits
//!    [`WirePayload::PairComplete`].
//! 6. Client calls [`ClientPairing::handle_complete`] -> verifies `client_id` and
//!    `server_ek_fingerprint`, returning [`ClientCredentials`] to persist locally.

use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::{
    ClientCredentials, PairedClientRecord, PairingCode, PairingKey, XWingKeypair, XWingPublicKey,
    ct_eq_32, generate_client_id, random_bytes, update_len_prefixed,
};
use crate::error::IpcError;
use crate::messages::{WireFrame, WirePayload};
use crate::{KEM_ALG_XWING_V1, PROTOCOL_VERSION};

/// Default time-to-live for a pending desktop pairing prompt (120 seconds).
pub const DEFAULT_PAIRING_TTL_SECS: u64 = 120;

/// Maximum allowed UTF-8 byte length for a client label displayed in the approval modal.
pub const MAX_CLIENT_LABEL_BYTES: usize = 128;

const PAIR_TRANSCRIPT_CONTEXT: &str = "BasePass 2026 IPC pair transcript v1";
const PAIR_KEY_KDF_CONTEXT: &str = "BasePass 2026 IPC pairing key v1";
const PAIR_SAS_KDF_CONTEXT: &str = "BasePass 2026 IPC pairing sas v1";
const PAIR_SERVER_MAC_DOMAIN: &[u8] = b"BasePass 2026 IPC pair server_mac v1";
const PAIR_CLIENT_MAC_DOMAIN: &[u8] = b"BasePass 2026 IPC pair client_mac v1";

struct PairTranscriptInputs<'a> {
    alg_id: u8,
    client_id: Uuid,
    client_label: &'a str,
    client_ek: &'a [u8],
    client_nonce: &'a [u8; 32],
    server_ek: &'a [u8],
    server_nonce: &'a [u8; 32],
    kem_ct: &'a [u8],
}

fn compute_pair_transcript(inputs: &PairTranscriptInputs<'_>) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(PAIR_TRANSCRIPT_CONTEXT);
    h.update(&PROTOCOL_VERSION.to_be_bytes());
    h.update(&[inputs.alg_id]);
    h.update(inputs.client_id.as_bytes());
    update_len_prefixed(&mut h, inputs.client_label.as_bytes());
    update_len_prefixed(&mut h, inputs.client_ek);
    h.update(inputs.client_nonce);
    update_len_prefixed(&mut h, inputs.server_ek);
    h.update(inputs.server_nonce);
    update_len_prefixed(&mut h, inputs.kem_ct);
    *h.finalize().as_bytes()
}

fn derive_pairing_secrets(
    shared_secret: &[u8; 32],
    transcript: &[u8; 32],
) -> (PairingKey, PairingCode) {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(shared_secret);
    ikm[32..].copy_from_slice(transcript);

    let key_bytes = blake3::derive_key(PAIR_KEY_KDF_CONTEXT, &ikm);
    let sas_bytes = blake3::derive_key(PAIR_SAS_KDF_CONTEXT, &ikm);
    ikm.zeroize();

    (
        PairingKey::from_bytes(key_bytes),
        PairingCode::from_digest(&sas_bytes),
    )
}

fn compute_pair_mac(pairing_key: &PairingKey, domain: &[u8], transcript: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(pairing_key.expose_bytes());
    h.update(domain);
    h.update(transcript);
    *h.finalize().as_bytes()
}

fn validate_label(label: &str) -> Result<(), IpcError> {
    if label.trim().is_empty() || label.len() > MAX_CLIENT_LABEL_BYTES {
        return Err(IpcError::InvalidCryptoMaterial(
            "client label must be 1..=128 non-whitespace UTF-8 bytes",
        ));
    }
    Ok(())
}

/// Client-side state machine for pairing with the BasePass desktop app.
#[derive(Debug)]
pub struct ClientPairing {
    client_id: Uuid,
    client_label: String,
    state: ClientPairingState,
}

#[derive(Debug)]
enum ClientPairingState {
    AwaitingChallenge {
        ephemeral_kp: XWingKeypair,
        client_nonce: [u8; 32],
    },
    AwaitingComplete {
        pairing_key: PairingKey,
        server_ek_fingerprint: [u8; 32],
        code: PairingCode,
    },
}

impl ClientPairing {
    /// Start a new post-quantum X-Wing pairing ceremony for `client_label`.
    ///
    /// Returns the client pairing state and the [`WireFrame`] (`PairStart`) to send.
    pub fn start(client_label: impl Into<String>) -> Result<(Self, WireFrame), IpcError> {
        let client_id = generate_client_id()?;
        Self::start_with_client_id(client_id, client_label)
    }

    /// Start pairing using a caller-supplied `client_id`.
    pub fn start_with_client_id(
        client_id: Uuid,
        client_label: impl Into<String>,
    ) -> Result<(Self, WireFrame), IpcError> {
        let client_label = client_label.into();
        validate_label(&client_label)?;

        let ephemeral_kp = XWingKeypair::generate()?;
        let client_nonce = random_bytes::<32>()?;
        let client_ek = ephemeral_kp.public_key().to_bytes();

        let frame = WireFrame::new(WirePayload::PairStart {
            alg_id: KEM_ALG_XWING_V1,
            client_id,
            client_label: client_label.clone(),
            client_ek,
            client_nonce,
        });

        Ok((
            Self {
                client_id,
                client_label,
                state: ClientPairingState::AwaitingChallenge {
                    ephemeral_kp,
                    client_nonce,
                },
            },
            frame,
        ))
    }

    /// Process the server's `PairChallenge` frame, returning the human-verifiable SAS
    /// [`PairingCode`] and the `PairConfirm` frame to send back to the server.
    pub fn handle_challenge(
        &mut self,
        frame: &WireFrame,
    ) -> Result<(PairingCode, WireFrame), IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let (alg_id, server_ek_bytes, server_nonce, kem_ct, server_mac) = match &frame.payload {
            WirePayload::PairChallenge {
                alg_id,
                server_ek,
                server_nonce,
                kem_ct,
                server_mac,
            } => (*alg_id, server_ek, server_nonce, kem_ct, server_mac),
            WirePayload::Error { code, message } => {
                return Err(IpcError::RemoteError {
                    code: *code,
                    message: message.clone(),
                });
            }
            _ => return Err(IpcError::UnexpectedMessage("expected pair_challenge")),
        };

        if alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcError::UnsupportedAlgorithm(alg_id));
        }
        let server_pk = XWingPublicKey::from_bytes(alg_id, server_ek_bytes)?;

        let (ephemeral_kp, client_nonce) = match &self.state {
            ClientPairingState::AwaitingChallenge {
                ephemeral_kp,
                client_nonce,
            } => (ephemeral_kp, *client_nonce),
            ClientPairingState::AwaitingComplete { .. } => {
                return Err(IpcError::UnexpectedMessage(
                    "pair_challenge already handled",
                ));
            }
        };

        let client_ek_bytes = ephemeral_kp.public_key().to_bytes();
        let ss = ephemeral_kp
            .decapsulate(kem_ct)
            .map_err(|_| IpcError::PairingFailed)?;
        let transcript = compute_pair_transcript(&PairTranscriptInputs {
            alg_id,
            client_id: self.client_id,
            client_label: &self.client_label,
            client_ek: &client_ek_bytes,
            client_nonce: &client_nonce,
            server_ek: server_ek_bytes,
            server_nonce,
            kem_ct,
        });
        let (pairing_key, code) = derive_pairing_secrets(
            basepass_crypto::secret::ExposeSecret::expose_secret(&ss),
            &transcript,
        );
        drop(ss);

        let expected_server_mac =
            compute_pair_mac(&pairing_key, PAIR_SERVER_MAC_DOMAIN, &transcript);
        if !ct_eq_32(&expected_server_mac, server_mac) {
            return Err(IpcError::PairingFailed);
        }

        let client_mac = compute_pair_mac(&pairing_key, PAIR_CLIENT_MAC_DOMAIN, &transcript);
        let server_ek_fingerprint = server_pk.fingerprint();

        // Transition state, dropping (and zeroizing) the ephemeral X-Wing secret key immediately.
        self.state = ClientPairingState::AwaitingComplete {
            pairing_key,
            server_ek_fingerprint,
            code,
        };

        let confirm = WireFrame::new(WirePayload::PairConfirm {
            client_id: self.client_id,
            client_mac,
        });
        Ok((code, confirm))
    }

    /// Return the derived SAS [`PairingCode`] once `PairChallenge` has been processed.
    #[must_use]
    pub fn pairing_code(&self) -> Option<PairingCode> {
        match &self.state {
            ClientPairingState::AwaitingChallenge { .. } => None,
            ClientPairingState::AwaitingComplete { code, .. } => Some(*code),
        }
    }

    /// Finalize pairing upon receiving `PairComplete`, consuming the state machine and
    /// returning long-term [`ClientCredentials`] to persist on the client.
    pub fn handle_complete(self, frame: &WireFrame) -> Result<ClientCredentials, IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let (client_id, server_fp) = match &frame.payload {
            WirePayload::PairComplete {
                client_id,
                server_ek_fingerprint,
            } => (*client_id, *server_ek_fingerprint),
            WirePayload::Error { code, message } => {
                return Err(IpcError::RemoteError {
                    code: *code,
                    message: message.clone(),
                });
            }
            _ => return Err(IpcError::UnexpectedMessage("expected pair_complete")),
        };

        let (pairing_key, expected_fp) = match self.state {
            ClientPairingState::AwaitingComplete {
                pairing_key,
                server_ek_fingerprint,
                ..
            } => (pairing_key, server_ek_fingerprint),
            ClientPairingState::AwaitingChallenge { .. } => {
                return Err(IpcError::UnexpectedMessage(
                    "pair_complete received before pair_challenge",
                ));
            }
        };

        if client_id != self.client_id || !ct_eq_32(&expected_fp, &server_fp) {
            return Err(IpcError::PairingFailed);
        }

        Ok(ClientCredentials {
            client_id: self.client_id,
            label: self.client_label,
            pairing_key,
            server_ek_fingerprint: expected_fp,
        })
    }
}

/// Summary displayed by the desktop app to ask the user to confirm pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPairingPrompt {
    pub client_id: Uuid,
    pub client_label: String,
    pub code: PairingCode,
    pub expires_at_unix_secs: u64,
}

/// Server-side state machine for pairing one client.
///
/// The derived [`PairingKey`] is NEVER released until the desktop app explicitly calls
/// [`Self::approve`] within the TTL AND the client proves possession via `PairConfirm`.
#[derive(Debug)]
pub struct ServerPairing {
    client_id: Uuid,
    client_label: String,
    server_ek_fingerprint: [u8; 32],
    pairing_key: PairingKey,
    code: PairingCode,
    expected_client_mac: [u8; 32],
    expires_at_unix_secs: u64,
    approved: bool,
}

impl ServerPairing {
    /// Handle an incoming `PairStart` frame using the server's X-Wing identity keypair.
    ///
    /// Returns `(Self, PairChallenge)` where `Self::prompt()` provides the one-time
    /// 6-digit SAS code to display in the desktop approval modal.
    pub fn handle_start(
        server_identity: &XWingKeypair,
        frame: &WireFrame,
        now_unix_secs: u64,
        ttl_secs: u64,
    ) -> Result<(Self, WireFrame), IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let (alg_id, client_id, client_label, client_ek_bytes, client_nonce) = match &frame.payload
        {
            WirePayload::PairStart {
                alg_id,
                client_id,
                client_label,
                client_ek,
                client_nonce,
            } => (*alg_id, *client_id, client_label, client_ek, client_nonce),
            _ => return Err(IpcError::UnexpectedMessage("expected pair_start")),
        };

        if alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcError::UnsupportedAlgorithm(alg_id));
        }
        validate_label(client_label)?;
        let client_pk = XWingPublicKey::from_bytes(alg_id, client_ek_bytes)?;

        let (kem_ct, ss) = client_pk.encapsulate()?;
        let server_nonce = random_bytes::<32>()?;
        let server_ek_bytes = server_identity.public_key().to_bytes();
        let server_ek_fingerprint = server_identity.public_key().fingerprint();

        let transcript = compute_pair_transcript(&PairTranscriptInputs {
            alg_id,
            client_id,
            client_label,
            client_ek: client_ek_bytes,
            client_nonce,
            server_ek: &server_ek_bytes,
            server_nonce: &server_nonce,
            kem_ct: &kem_ct,
        });
        let (pairing_key, code) = derive_pairing_secrets(
            basepass_crypto::secret::ExposeSecret::expose_secret(&ss),
            &transcript,
        );
        drop(ss);

        let server_mac = compute_pair_mac(&pairing_key, PAIR_SERVER_MAC_DOMAIN, &transcript);
        let expected_client_mac =
            compute_pair_mac(&pairing_key, PAIR_CLIENT_MAC_DOMAIN, &transcript);

        let challenge = WireFrame::new(WirePayload::PairChallenge {
            alg_id: KEM_ALG_XWING_V1,
            server_ek: server_ek_bytes,
            server_nonce,
            kem_ct,
            server_mac,
        });

        let expires_at_unix_secs = now_unix_secs.saturating_add(ttl_secs);
        Ok((
            Self {
                client_id,
                client_label: client_label.clone(),
                server_ek_fingerprint,
                pairing_key,
                code,
                expected_client_mac,
                expires_at_unix_secs,
                approved: false,
            },
            challenge,
        ))
    }

    /// Return the non-secret prompt details for the desktop confirmation UI.
    #[must_use]
    pub fn prompt(&self) -> PendingPairingPrompt {
        PendingPairingPrompt {
            client_id: self.client_id,
            client_label: self.client_label.clone(),
            code: self.code,
            expires_at_unix_secs: self.expires_at_unix_secs,
        }
    }

    /// Mark the pairing as confirmed by the user in the desktop app after verifying the
    /// displayed 6-digit SAS code.
    pub fn approve(&mut self, now_unix_secs: u64) -> Result<(), IpcError> {
        if now_unix_secs > self.expires_at_unix_secs {
            return Err(IpcError::PairingExpired);
        }
        self.approved = true;
        Ok(())
    }

    /// Complete pairing after receiving `PairConfirm` from the client.
    ///
    /// Fails with [`IpcError::PairingNotApproved`] if [`Self::approve`] was not called,
    /// [`IpcError::PairingExpired`] if past TTL, or [`IpcError::PairingFailed`] if the
    /// client MAC or `client_id` does not match.
    pub fn handle_confirm(
        self,
        frame: &WireFrame,
        now_unix_secs: u64,
    ) -> Result<(PairedClientRecord, WireFrame), IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        if now_unix_secs > self.expires_at_unix_secs {
            return Err(IpcError::PairingExpired);
        }
        if !self.approved {
            return Err(IpcError::PairingNotApproved);
        }

        let (client_id, client_mac) = match &frame.payload {
            WirePayload::PairConfirm {
                client_id,
                client_mac,
            } => (*client_id, client_mac),
            _ => return Err(IpcError::UnexpectedMessage("expected pair_confirm")),
        };

        if client_id != self.client_id || !ct_eq_32(&self.expected_client_mac, client_mac) {
            return Err(IpcError::PairingFailed);
        }

        let record = PairedClientRecord {
            client_id: self.client_id,
            label: self.client_label,
            pairing_key: self.pairing_key,
            server_ek_fingerprint: self.server_ek_fingerprint,
            paired_at_unix_secs: now_unix_secs,
        };
        let complete = WireFrame::new(WirePayload::PairComplete {
            client_id: self.client_id,
            server_ek_fingerprint: self.server_ek_fingerprint,
        });
        Ok((record, complete))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_xwing_pairing_ceremony_succeeds_when_approved() {
        let server_id = XWingKeypair::generate().unwrap();
        let now = 1_770_000_000u64;

        let (mut client, start_frame) = ClientPairing::start("Firefox Browser Extension").unwrap();
        let (mut server, challenge_frame) =
            ServerPairing::handle_start(&server_id, &start_frame, now, DEFAULT_PAIRING_TTL_SECS)
                .unwrap();

        let (client_code, confirm_frame) = client.handle_challenge(&challenge_frame).unwrap();
        assert_eq!(client_code, server.prompt().code);
        assert_eq!(client.pairing_code(), Some(client_code));

        // User confirms the matching 6-digit code in the desktop app.
        server.approve(now + 10).unwrap();

        let (record, complete_frame) = server.handle_confirm(&confirm_frame, now + 11).unwrap();
        let creds = client.handle_complete(&complete_frame).unwrap();

        assert_eq!(record.client_id, creds.client_id);
        assert_eq!(record.label, "Firefox Browser Extension");
        assert_eq!(record.server_ek_fingerprint, creds.server_ek_fingerprint);
        assert_eq!(
            record.pairing_key.expose_bytes(),
            creds.pairing_key.expose_bytes()
        );
    }

    #[test]
    fn pairing_rejected_without_desktop_approval() {
        let server_id = XWingKeypair::generate().unwrap();
        let now = 1_770_000_000u64;

        let (mut client, start_frame) = ClientPairing::start("bp CLI").unwrap();
        let (server, challenge_frame) =
            ServerPairing::handle_start(&server_id, &start_frame, now, DEFAULT_PAIRING_TTL_SECS)
                .unwrap();
        let (_code, confirm_frame) = client.handle_challenge(&challenge_frame).unwrap();

        // Did NOT call server.approve(...)!
        assert!(matches!(
            server.handle_confirm(&confirm_frame, now + 1),
            Err(IpcError::PairingNotApproved)
        ));
    }

    #[test]
    fn pairing_rejected_when_expired() {
        let server_id = XWingKeypair::generate().unwrap();
        let now = 1_770_000_000u64;

        let (mut client, start_frame) = ClientPairing::start("bp CLI").unwrap();
        let (mut server, challenge_frame) =
            ServerPairing::handle_start(&server_id, &start_frame, now, 30).unwrap();
        let (_code, confirm_frame) = client.handle_challenge(&challenge_frame).unwrap();

        assert!(matches!(
            server.approve(now + 31),
            Err(IpcError::PairingExpired)
        ));
        assert!(matches!(
            server.handle_confirm(&confirm_frame, now + 31),
            Err(IpcError::PairingExpired)
        ));
    }

    #[test]
    fn pairing_rejects_tampered_server_mac_and_client_mac() {
        let server_id = XWingKeypair::generate().unwrap();
        let now = 1_770_000_000u64;

        let (mut client, start_frame) = ClientPairing::start("Chrome Extension").unwrap();
        let (mut server, mut challenge_frame) =
            ServerPairing::handle_start(&server_id, &start_frame, now, DEFAULT_PAIRING_TTL_SECS)
                .unwrap();

        // Tamper server_mac -> client rejects.
        let mut bad_challenge = challenge_frame.clone();
        if let WirePayload::PairChallenge {
            ref mut server_mac, ..
        } = bad_challenge.payload
        {
            server_mac[0] ^= 0x01;
        }
        assert!(matches!(
            client.handle_challenge(&bad_challenge),
            Err(IpcError::PairingFailed)
        ));

        // Good challenge, tampered client_mac -> server rejects.
        let (_code, mut confirm_frame) = client.handle_challenge(&challenge_frame).unwrap();
        if let WirePayload::PairConfirm {
            ref mut client_mac, ..
        } = confirm_frame.payload
        {
            client_mac[31] ^= 0x80;
        }
        server.approve(now + 1).unwrap();
        assert!(matches!(
            server.handle_confirm(&confirm_frame, now + 2),
            Err(IpcError::PairingFailed)
        ));

        // Unused mut suppression check: verify algorithm id tampering fails too.
        if let WirePayload::PairChallenge { ref mut alg_id, .. } = challenge_frame.payload {
            *alg_id = 0xFF;
        }
        let (mut client2, _) = ClientPairing::start("Chrome Extension").unwrap();
        assert!(matches!(
            client2.handle_challenge(&challenge_frame),
            Err(IpcError::UnsupportedAlgorithm(0xFF))
        ));
    }
}
