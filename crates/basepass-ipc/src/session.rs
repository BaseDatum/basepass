// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum authenticated session handshake (X-Wing) and encrypted frame transport
//! (XChaCha20-Poly1305 with strict monotonic counter nonces).
//!
//! Sans-I/O and `wasm32`-clean. All ephemeral handshake keys, session cipher keys, nonce
//! salts, and temporary plaintext JSON serialization buffers are zeroized on drop (and on
//! explicit [`Session::close`]).

use core::fmt;

use basepass_crypto::secret::ExposeSecret;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    ClientCredentials, PairedClientStore, PairingKey, XWingKeypair, XWingPublicKey,
    compute_client_hello_mac, ct_eq_32, random_bytes, update_len_prefixed,
};
use crate::error::IpcError;
use crate::messages::{
    IpcRequest, IpcResponse, RpcRequestEnvelope, RpcResponseEnvelope, WireFrame, WirePayload,
};
use crate::{AEAD_ALG_XCHACHA20_POLY1305_V1, KEM_ALG_XWING_V1, MAX_FRAME_BYTES, PROTOCOL_VERSION};

const SESSION_TRANSCRIPT_CONTEXT: &str = "BasePass 2026 IPC session transcript v1";
const C2S_KEY_KDF_CONTEXT: &str = "BasePass 2026 IPC c2s key v1";
const S2C_KEY_KDF_CONTEXT: &str = "BasePass 2026 IPC s2c key v1";
const C2S_NONCE_KDF_CONTEXT: &str = "BasePass 2026 IPC c2s nonce v1";
const S2C_NONCE_KDF_CONTEXT: &str = "BasePass 2026 IPC s2c nonce v1";
const SERVER_FINISH_DOMAIN: &[u8] = b"BasePass 2026 IPC server_finish v1";
const CLIENT_FINISH_DOMAIN: &[u8] = b"BasePass 2026 IPC client_finish v1";
const FRAME_AAD_PREFIX: &[u8; 9] = b"BP-IPC-V1";

const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

/// Endpoint role in an authenticated IPC session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// Initiator (CLI, browser native host, SSH bridge, passkey plugin).
    Client,
    /// Responder (BasePass desktop application).
    Server,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedSessionMaterial {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    c2s_nonce_salt: [u8; 16],
    s2c_nonce_salt: [u8; 16],
    server_finish_mac: [u8; 32],
    client_finish_mac: [u8; 32],
}

fn compute_session_transcript(
    alg_id: u8,
    client_id: Uuid,
    client_nonce: &[u8; 32],
    client_eph_ek: &[u8],
    server_nonce: &[u8; 32],
    kem_ct: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(SESSION_TRANSCRIPT_CONTEXT);
    h.update(&PROTOCOL_VERSION.to_be_bytes());
    h.update(&[alg_id]);
    h.update(client_id.as_bytes());
    h.update(client_nonce);
    update_len_prefixed(&mut h, client_eph_ek);
    h.update(server_nonce);
    update_len_prefixed(&mut h, kem_ct);
    *h.finalize().as_bytes()
}

fn derive_session_material(
    pairing_key: &PairingKey,
    ephemeral_ss: &[u8; 32],
    transcript: &[u8; 32],
) -> DerivedSessionMaterial {
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(pairing_key.expose_bytes());
    ikm[32..64].copy_from_slice(ephemeral_ss);
    ikm[64..96].copy_from_slice(transcript);

    let c2s_key = blake3::derive_key(C2S_KEY_KDF_CONTEXT, &ikm);
    let s2c_key = blake3::derive_key(S2C_KEY_KDF_CONTEXT, &ikm);
    let mut c2s_nonce_full = blake3::derive_key(C2S_NONCE_KDF_CONTEXT, &ikm);
    let mut s2c_nonce_full = blake3::derive_key(S2C_NONCE_KDF_CONTEXT, &ikm);
    ikm.zeroize();

    let mut c2s_nonce_salt = [0u8; 16];
    c2s_nonce_salt.copy_from_slice(&c2s_nonce_full[..16]);
    c2s_nonce_full.zeroize();

    let mut s2c_nonce_salt = [0u8; 16];
    s2c_nonce_salt.copy_from_slice(&s2c_nonce_full[..16]);
    s2c_nonce_full.zeroize();

    let server_finish_mac = compute_finish_mac(&s2c_key, SERVER_FINISH_DOMAIN, transcript);
    let client_finish_mac = compute_finish_mac(&c2s_key, CLIENT_FINISH_DOMAIN, transcript);

    DerivedSessionMaterial {
        c2s_key,
        s2c_key,
        c2s_nonce_salt,
        s2c_nonce_salt,
        server_finish_mac,
        client_finish_mac,
    }
}

fn compute_finish_mac(key: &[u8; 32], domain: &[u8], transcript: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(domain);
    h.update(transcript);
    *h.finalize().as_bytes()
}

/// Client-side post-quantum X-Wing authenticated session handshake.
#[derive(Debug)]
pub struct ClientHandshake {
    client_id: Uuid,
    pairing_key: PairingKey,
    ephemeral_kp: XWingKeypair,
    client_nonce: [u8; 32],
}

impl ClientHandshake {
    /// Begin a new authenticated session using pinned [`ClientCredentials`].
    ///
    /// Generates a fresh per-connection ephemeral X-Wing keypair and returns
    /// `(Self, ClientHello)`.
    pub fn start(creds: &ClientCredentials) -> Result<(Self, WireFrame), IpcError> {
        let ephemeral_kp = XWingKeypair::generate()?;
        let client_nonce = random_bytes::<32>()?;
        let client_eph_ek = ephemeral_kp.public_key().to_bytes();
        let hello_mac = compute_client_hello_mac(
            &creds.pairing_key,
            KEM_ALG_XWING_V1,
            creds.client_id,
            &client_nonce,
            &client_eph_ek,
        );

        let hello = WireFrame::new(WirePayload::ClientHello {
            alg_id: KEM_ALG_XWING_V1,
            client_id: creds.client_id,
            client_nonce,
            client_eph_ek,
            hello_mac,
        });

        Ok((
            Self {
                client_id: creds.client_id,
                pairing_key: creds.pairing_key.clone(),
                ephemeral_kp,
                client_nonce,
            },
            hello,
        ))
    }

    /// Process `ServerHello`, authenticate the server, destroy the ephemeral X-Wing
    /// decapsulation key, and produce `(Session, ClientFinish)`.
    pub fn finish(self, frame: &WireFrame) -> Result<(Session, WireFrame), IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let (alg_id, server_nonce, kem_ct, server_finish_mac) = match &frame.payload {
            WirePayload::ServerHello {
                alg_id,
                server_nonce,
                kem_ct,
                server_finish_mac,
            } => (*alg_id, server_nonce, kem_ct, server_finish_mac),
            WirePayload::Error { code, message } => {
                return Err(IpcError::RemoteError {
                    code: *code,
                    message: message.clone(),
                });
            }
            _ => return Err(IpcError::UnexpectedMessage("expected server_hello")),
        };

        if alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcError::UnsupportedAlgorithm(alg_id));
        }

        let client_eph_ek = self.ephemeral_kp.public_key().to_bytes();
        let ss = self.ephemeral_kp.decapsulate(kem_ct)?;
        let transcript = compute_session_transcript(
            alg_id,
            self.client_id,
            &self.client_nonce,
            &client_eph_ek,
            server_nonce,
            kem_ct,
        );
        let derived = derive_session_material(&self.pairing_key, ss.expose_secret(), &transcript);
        drop(ss);

        if !ct_eq_32(&derived.server_finish_mac, server_finish_mac) {
            return Err(IpcError::HandshakeFailed);
        }

        let finish_frame = WireFrame::new(WirePayload::ClientFinish {
            client_finish_mac: derived.client_finish_mac,
        });

        let session = Session::from_derived(self.client_id, SessionRole::Client, &derived);
        Ok((session, finish_frame))
    }
}

/// Server-side post-quantum X-Wing authenticated session handshake.
///
/// Rejects unknown/unpaired clients immediately on `ClientHello` before any vault RPC
/// can ever be processed.
pub struct ServerHandshake {
    client_id: Uuid,
    client_label: String,
    derived: DerivedSessionMaterial,
}

impl fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("client_id", &self.client_id)
            .field("client_label", &self.client_label)
            .field("derived", &basepass_crypto::secret::REDACTED)
            .finish()
    }
}

impl ServerHandshake {
    /// Validate `ClientHello` against the pinned [`PairedClientStore`] and emit `ServerHello`.
    ///
    /// Returns [`IpcError::NotPaired`] immediately if `client_id` is not pinned in `store`,
    /// or [`IpcError::HandshakeFailed`] if `hello_mac` fails constant-time verification.
    pub fn accept_hello(
        store: &impl PairedClientStore,
        frame: &WireFrame,
    ) -> Result<(Self, WireFrame), IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let (alg_id, client_id, client_nonce, client_eph_ek_bytes, hello_mac) = match &frame.payload
        {
            WirePayload::ClientHello {
                alg_id,
                client_id,
                client_nonce,
                client_eph_ek,
                hello_mac,
            } => (*alg_id, *client_id, client_nonce, client_eph_ek, hello_mac),
            _ => return Err(IpcError::UnexpectedMessage("expected client_hello")),
        };

        if alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcError::UnsupportedAlgorithm(alg_id));
        }

        let record = store
            .get_paired_client(client_id)
            .ok_or(IpcError::NotPaired)?;

        let expected_hello_mac = compute_client_hello_mac(
            &record.pairing_key,
            alg_id,
            client_id,
            client_nonce,
            client_eph_ek_bytes,
        );
        if !ct_eq_32(&expected_hello_mac, hello_mac) {
            return Err(IpcError::HandshakeFailed);
        }

        let client_eph_pk = XWingPublicKey::from_bytes(alg_id, client_eph_ek_bytes)?;
        let (kem_ct, ss) = client_eph_pk.encapsulate()?;
        let server_nonce = random_bytes::<32>()?;

        let transcript = compute_session_transcript(
            alg_id,
            client_id,
            client_nonce,
            client_eph_ek_bytes,
            &server_nonce,
            &kem_ct,
        );
        let derived = derive_session_material(&record.pairing_key, ss.expose_secret(), &transcript);
        drop(ss);

        let server_hello = WireFrame::new(WirePayload::ServerHello {
            alg_id: KEM_ALG_XWING_V1,
            server_nonce,
            kem_ct,
            server_finish_mac: derived.server_finish_mac,
        });

        Ok((
            Self {
                client_id,
                client_label: record.label,
                derived,
            },
            server_hello,
        ))
    }

    /// Client identifier being authenticated.
    #[must_use]
    pub const fn client_id(&self) -> Uuid {
        self.client_id
    }

    /// Human-readable label of the paired client.
    #[must_use]
    pub fn client_label(&self) -> &str {
        &self.client_label
    }

    /// Verify `ClientFinish` in constant time and transition to an established [`Session`].
    pub fn finish(self, frame: &WireFrame) -> Result<Session, IpcError> {
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let client_finish_mac = match &frame.payload {
            WirePayload::ClientFinish { client_finish_mac } => client_finish_mac,
            _ => return Err(IpcError::UnexpectedMessage("expected client_finish")),
        };

        if !ct_eq_32(&self.derived.client_finish_mac, client_finish_mac) {
            return Err(IpcError::HandshakeFailed);
        }

        Ok(Session::from_derived(
            self.client_id,
            SessionRole::Server,
            &self.derived,
        ))
    }
}

/// Directional symmetric key & nonce state, automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct DirectionState {
    key: [u8; 32],
    nonce_salt: [u8; 16],
    #[zeroize(skip)]
    direction_byte: u8,
    #[zeroize(skip)]
    next_seq: u64,
}

impl DirectionState {
    fn build_nonce(&self, seq: u64) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&self.nonce_salt);
        nonce[16..24].copy_from_slice(&seq.to_be_bytes());
        nonce
    }

    fn build_aad(&self, client_id: Uuid, seq: u64) -> [u8; 36] {
        // BP-IPC-V1 (9) || v (2) || dir (1) || seq (8) || client_id (16) = 36 bytes
        let mut aad = [0u8; 36];
        aad[0..9].copy_from_slice(FRAME_AAD_PREFIX);
        aad[9..11].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        aad[11] = self.direction_byte;
        aad[12..20].copy_from_slice(&seq.to_be_bytes());
        aad[20..36].copy_from_slice(client_id.as_bytes());
        aad
    }

    fn encrypt(&mut self, client_id: Uuid, plaintext: &[u8]) -> Result<(u64, Vec<u8>), IpcError> {
        let seq = self.next_seq;
        if seq == u64::MAX {
            return Err(IpcError::CounterExhausted);
        }
        let nonce_bytes = self.build_nonce(seq);
        let aad = self.build_aad(client_id, seq);

        let mut key = Key::from(self.key);
        let cipher = XChaCha20Poly1305::new(&key);
        key.zeroize();
        let nonce = XNonce::from(nonce_bytes);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| IpcError::Aead)?;

        self.next_seq = seq + 1;
        Ok((seq, ct))
    }

    fn decrypt(
        &mut self,
        client_id: Uuid,
        seq: u64,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, IpcError> {
        if seq != self.next_seq {
            return Err(IpcError::SequenceMismatch {
                expected: self.next_seq,
                actual: seq,
            });
        }
        if seq == u64::MAX {
            return Err(IpcError::CounterExhausted);
        }
        let nonce_bytes = self.build_nonce(seq);
        let aad = self.build_aad(client_id, seq);

        let mut key = Key::from(self.key);
        let cipher = XChaCha20Poly1305::new(&key);
        key.zeroize();
        let nonce = XNonce::from(nonce_bytes);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| IpcError::Aead)?;

        self.next_seq = seq + 1;
        Ok(Zeroizing::new(plaintext))
    }
}

/// Established, mutually authenticated, forward-secret IPC session.
///
/// Encrypts every RPC with XChaCha20-Poly1305 using directional 256-bit keys,
/// strict monotonic 64-bit counter nonces, and protocol/client/direction/sequence AAD.
/// All ephemeral session keys and salts are zeroized on [`Session::close`] and on `Drop`.
pub struct Session {
    client_id: Uuid,
    role: SessionRole,
    send: DirectionState,
    recv: DirectionState,
    closed: bool,
}

impl Session {
    fn from_derived(client_id: Uuid, role: SessionRole, derived: &DerivedSessionMaterial) -> Self {
        let (send, recv) = match role {
            SessionRole::Client => (
                DirectionState {
                    key: derived.c2s_key,
                    nonce_salt: derived.c2s_nonce_salt,
                    direction_byte: DIR_C2S,
                    next_seq: 0,
                },
                DirectionState {
                    key: derived.s2c_key,
                    nonce_salt: derived.s2c_nonce_salt,
                    direction_byte: DIR_S2C,
                    next_seq: 0,
                },
            ),
            SessionRole::Server => (
                DirectionState {
                    key: derived.s2c_key,
                    nonce_salt: derived.s2c_nonce_salt,
                    direction_byte: DIR_S2C,
                    next_seq: 0,
                },
                DirectionState {
                    key: derived.c2s_key,
                    nonce_salt: derived.c2s_nonce_salt,
                    direction_byte: DIR_C2S,
                    next_seq: 0,
                },
            ),
        };
        Self {
            client_id,
            role,
            send,
            recv,
            closed: false,
        }
    }

    /// Authenticated client UUID bound to this session.
    #[must_use]
    pub const fn client_id(&self) -> Uuid {
        self.client_id
    }

    /// Endpoint role ([`SessionRole::Client`] or [`SessionRole::Server`]).
    #[must_use]
    pub const fn role(&self) -> SessionRole {
        self.role
    }

    /// Next outbound frame sequence number.
    #[must_use]
    pub const fn next_send_seq(&self) -> u64 {
        self.send.next_seq
    }

    /// Next expected inbound frame sequence number.
    #[must_use]
    pub const fn next_recv_seq(&self) -> u64 {
        self.recv.next_seq
    }

    /// Whether [`Session::close`] has been called and all keys zeroized.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Immediately zeroize all ephemeral session keys and mark the session closed.
    ///
    /// Called automatically on `Drop` as well.
    pub fn close(&mut self) {
        self.send.zeroize();
        self.recv.zeroize();
        self.closed = true;
    }

    /// Encrypt arbitrary plaintext bytes into an authenticated [`WireFrame`].
    pub fn seal_bytes(&mut self, plaintext: &[u8]) -> Result<WireFrame, IpcError> {
        if self.closed {
            return Err(IpcError::SessionClosed);
        }
        if plaintext.len() > MAX_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge {
                actual: plaintext.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let (seq, ct) = self.send.encrypt(self.client_id, plaintext)?;
        Ok(WireFrame::new(WirePayload::Encrypted {
            aead_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
            seq,
            ct,
        }))
    }

    /// Decrypt and authenticate an inbound [`WireFrame`] into a zeroizing plaintext buffer.
    pub fn open_bytes(&mut self, frame: &WireFrame) -> Result<Zeroizing<Vec<u8>>, IpcError> {
        if self.closed {
            return Err(IpcError::SessionClosed);
        }
        if frame.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(frame.v));
        }
        let (aead_id, seq, ct) = match &frame.payload {
            WirePayload::Encrypted { aead_id, seq, ct } => (*aead_id, *seq, ct),
            WirePayload::Error { code, message } => {
                return Err(IpcError::RemoteError {
                    code: *code,
                    message: message.clone(),
                });
            }
            _ => return Err(IpcError::UnexpectedMessage("expected encrypted frame")),
        };
        if aead_id != AEAD_ALG_XCHACHA20_POLY1305_V1 {
            return Err(IpcError::UnsupportedAlgorithm(aead_id));
        }
        self.recv.decrypt(self.client_id, seq, ct)
    }

    /// Serialize any JSON payload into a zeroizing buffer and encrypt it into a [`WireFrame`].
    pub fn seal_json<T: Serialize>(&mut self, message: &T) -> Result<WireFrame, IpcError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(message)?);
        self.seal_bytes(&plaintext)
    }

    /// Decrypt a [`WireFrame`] into a zeroizing buffer and deserialize it as `T`.
    pub fn open_json<T: DeserializeOwned>(&mut self, frame: &WireFrame) -> Result<T, IpcError> {
        let plaintext = self.open_bytes(frame)?;
        Ok(serde_json::from_slice(&plaintext)?)
    }

    /// Encrypt a versioned [`RpcRequestEnvelope`] (`id`, [`IpcRequest`]) into a [`WireFrame`].
    pub fn seal_request(&mut self, id: u64, request: &IpcRequest) -> Result<WireFrame, IpcError> {
        let env = RpcRequestEnvelope::new(id, request.clone());
        self.seal_json(&env)
    }

    /// Decrypt and validate an inbound [`RpcRequestEnvelope`].
    pub fn open_request(&mut self, frame: &WireFrame) -> Result<RpcRequestEnvelope, IpcError> {
        let env: RpcRequestEnvelope = self.open_json(frame)?;
        if env.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(env.v));
        }
        Ok(env)
    }

    /// Encrypt a versioned [`RpcResponseEnvelope`] (`id`, [`IpcResponse`]) into a [`WireFrame`].
    pub fn seal_response(
        &mut self,
        id: u64,
        response: &IpcResponse,
    ) -> Result<WireFrame, IpcError> {
        let env = RpcResponseEnvelope::new(id, response.clone());
        self.seal_json(&env)
    }

    /// Decrypt and validate an inbound [`RpcResponseEnvelope`].
    pub fn open_response(&mut self, frame: &WireFrame) -> Result<RpcResponseEnvelope, IpcError> {
        let env: RpcResponseEnvelope = self.open_json(frame)?;
        if env.v != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion(env.v));
        }
        Ok(env)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

impl ZeroizeOnDrop for Session {}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("client_id", &self.client_id)
            .field("role", &self.role)
            .field("next_send_seq", &self.send.next_seq)
            .field("next_recv_seq", &self.recv.next_seq)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use basepass_crypto::secret::{ExposeSecret, SecretString};

    use super::*;
    use crate::crypto::{InMemoryPairedClientStore, PairedClientRecord};
    use crate::messages::{ItemQueryFilter, UnlockMethod};
    use crate::pairing::{ClientPairing, DEFAULT_PAIRING_TTL_SECS, ServerPairing};

    fn pair_fixture() -> (InMemoryPairedClientStore, ClientCredentials) {
        let server_id = XWingKeypair::generate().unwrap();
        let now = 1_770_000_000u64;
        let (mut cp, start) = ClientPairing::start("bp CLI").unwrap();
        let (mut sp, challenge) =
            ServerPairing::handle_start(&server_id, &start, now, DEFAULT_PAIRING_TTL_SECS).unwrap();
        let (_code, confirm) = cp.handle_challenge(&challenge).unwrap();
        sp.approve(now + 1).unwrap();
        let (record, complete) = sp.handle_confirm(&confirm, now + 2).unwrap();
        let creds = cp.handle_complete(&complete).unwrap();
        let mut store = InMemoryPairedClientStore::new();
        store.insert(record);
        (store, creds)
    }

    fn establish_sessions() -> (Session, Session) {
        let (store, creds) = pair_fixture();
        let (client_hs, client_hello) = ClientHandshake::start(&creds).unwrap();
        let (server_hs, server_hello) =
            ServerHandshake::accept_hello(&store, &client_hello).unwrap();
        let (client_session, client_finish) = client_hs.finish(&server_hello).unwrap();
        let server_session = server_hs.finish(&client_finish).unwrap();
        (client_session, server_session)
    }

    #[test]
    fn authenticated_handshake_and_encrypted_rpc_roundtrip() {
        let (mut client, mut server) = establish_sessions();
        assert_eq!(client.client_id(), server.client_id());

        // 1. Ping -> Pong
        let req_frame = client.seal_request(1, &IpcRequest::Ping).unwrap();
        let req = server.open_request(&req_frame).unwrap();
        assert_eq!(req.id, 1);
        assert!(matches!(req.payload, IpcRequest::Ping));

        let resp_frame = server
            .seal_response(
                1,
                &IpcResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                },
            )
            .unwrap();
        let resp = client.open_response(&resp_frame).unwrap();
        assert_eq!(resp.id, 1);
        assert!(matches!(
            resp.payload,
            IpcResponse::Pong {
                protocol_version: 1
            }
        ));

        // 2. Secret-carrying RPC (Unlock with passphrase + TotpCode response)
        let unlock = IpcRequest::Unlock {
            vault_id: None,
            method: UnlockMethod::Passphrase {
                passphrase: SecretString::from("correct-horse-battery-staple"),
            },
        };
        // Debug representation must redact secrets.
        let debug_str = format!("{unlock:?}");
        assert!(!debug_str.contains("correct-horse-battery-staple"));

        let unlock_frame = client.seal_request(2, &unlock).unwrap();
        // Ciphertext wire frame must not contain plaintext passphrase.
        let wire_json = serde_json::to_string(&unlock_frame).unwrap();
        assert!(!wire_json.contains("correct-horse-battery-staple"));

        let opened = server.open_request(&unlock_frame).unwrap();
        match opened.payload {
            IpcRequest::Unlock {
                method: UnlockMethod::Passphrase { passphrase },
                ..
            } => assert_eq!(passphrase.expose_secret(), "correct-horse-battery-staple"),
            other => panic!("unexpected request: {other:?}"),
        }

        let totp_resp = IpcResponse::TotpCode {
            code: SecretString::from("482917"),
            remaining_secs: 18,
            period_secs: 30,
        };
        assert!(!format!("{totp_resp:?}").contains("482917"));
        let totp_frame = server.seal_response(2, &totp_resp).unwrap();
        let opened_resp = client.open_response(&totp_frame).unwrap();
        match opened_resp.payload {
            IpcResponse::TotpCode {
                code,
                remaining_secs,
                period_secs,
            } => {
                assert_eq!(code.expose_secret(), "482917");
                assert_eq!(remaining_secs, 18);
                assert_eq!(period_secs, 30);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn rejects_unpaired_client_before_any_vault_command() {
        let store = InMemoryPairedClientStore::new();
        let bogus_creds = ClientCredentials {
            client_id: crate::crypto::generate_client_id().unwrap(),
            label: "rogue".into(),
            pairing_key: PairingKey::generate().unwrap(),
            server_ek_fingerprint: [0u8; 32],
        };
        let (_hs, client_hello) = ClientHandshake::start(&bogus_creds).unwrap();
        assert!(matches!(
            ServerHandshake::accept_hello(&store, &client_hello),
            Err(IpcError::NotPaired)
        ));
    }

    #[test]
    fn rejects_wrong_pairing_key_for_known_client_id() {
        let (store, mut creds) = pair_fixture();
        // Keep the paired client_id, swap pairing_key to a wrong key.
        creds.pairing_key = PairingKey::generate().unwrap();
        let (_hs, client_hello) = ClientHandshake::start(&creds).unwrap();
        assert!(matches!(
            ServerHandshake::accept_hello(&store, &client_hello),
            Err(IpcError::HandshakeFailed)
        ));
    }

    #[test]
    fn rejects_revoked_client() {
        let (mut store, creds) = pair_fixture();
        assert!(store.revoke(creds.client_id));
        let (_hs, client_hello) = ClientHandshake::start(&creds).unwrap();
        assert!(matches!(
            ServerHandshake::accept_hello(&store, &client_hello),
            Err(IpcError::NotPaired)
        ));
    }

    #[test]
    fn rejects_replay_reordering_reflection_and_ciphertext_tampering() {
        let (mut client, mut server) = establish_sessions();

        let f0 = client
            .seal_request(
                10,
                &IpcRequest::ItemQuery {
                    vault_id: None,
                    filter: ItemQueryFilter::default(),
                },
            )
            .unwrap();
        let f1 = client.seal_request(11, &IpcRequest::Status).unwrap();

        // Out-of-order frame (seq 1 before seq 0) must be rejected.
        assert!(matches!(
            server.open_request(&f1),
            Err(IpcError::SequenceMismatch {
                expected: 0,
                actual: 1
            })
        ));

        // Reflection back to sender must fail AEAD (directional key + direction byte in AAD).
        assert!(matches!(client.open_response(&f0), Err(IpcError::Aead)));

        // Tampering ciphertext fails AEAD without advancing recv_seq.
        let mut tampered = f0.clone();
        if let WirePayload::Encrypted { ref mut ct, .. } = tampered.payload {
            ct[0] ^= 0xFF;
        }
        assert!(matches!(
            server.open_request(&tampered),
            Err(IpcError::Aead)
        ));

        // Valid seq 0 still opens cleanly; replaying seq 0 then fails.
        assert!(server.open_request(&f0).is_ok());
        assert!(matches!(
            server.open_request(&f0),
            Err(IpcError::SequenceMismatch {
                expected: 1,
                actual: 0
            })
        ));

        // Seq 1 opens cleanly.
        assert!(server.open_request(&f1).is_ok());
    }

    #[test]
    fn close_zeroizes_ephemeral_session_keys_and_blocks_further_use() {
        let (mut client, mut server) = establish_sessions();
        assert_ne!(client.send.key, [0u8; 32]);
        assert_ne!(client.recv.key, [0u8; 32]);

        client.close();
        assert!(client.is_closed());
        assert_eq!(client.send.key, [0u8; 32]);
        assert_eq!(client.recv.key, [0u8; 32]);
        assert_eq!(client.send.nonce_salt, [0u8; 16]);
        assert_eq!(client.recv.nonce_salt, [0u8; 16]);

        assert!(matches!(
            client.seal_request(1, &IpcRequest::Ping),
            Err(IpcError::SessionClosed)
        ));

        let server_frame = server
            .seal_response(
                1,
                &IpcResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                },
            )
            .unwrap();
        assert!(matches!(
            client.open_response(&server_frame),
            Err(IpcError::SessionClosed)
        ));
    }

    #[test]
    fn rejects_server_hello_with_corrupted_mac_or_wrong_client_store() {
        let (store, creds) = pair_fixture();
        let (client_hs, client_hello) = ClientHandshake::start(&creds).unwrap();
        let (_server_hs, mut server_hello) =
            ServerHandshake::accept_hello(&store, &client_hello).unwrap();
        if let WirePayload::ServerHello {
            ref mut server_finish_mac,
            ..
        } = server_hello.payload
        {
            server_finish_mac[0] ^= 0x42;
        }
        assert!(matches!(
            client_hs.finish(&server_hello),
            Err(IpcError::HandshakeFailed)
        ));

        // Verify a second client record doesn't collide with first.
        let mut store2 = InMemoryPairedClientStore::new();
        store2.insert(PairedClientRecord {
            client_id: crate::crypto::generate_client_id().unwrap(),
            label: "other".into(),
            pairing_key: PairingKey::generate().unwrap(),
            server_ek_fingerprint: [1u8; 32],
            paired_at_unix_secs: 1,
        });
        assert!(matches!(
            ServerHandshake::accept_hello(&store2, &client_hello),
            Err(IpcError::NotPaired)
        ));
    }
}
