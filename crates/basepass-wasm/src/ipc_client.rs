// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Stateful post-quantum X-Wing IPC client for MV3 browser extensions in Paired Mode.
//!
//! Wraps [`basepass_ipc::ClientPairing`], [`basepass_ipc::ClientHandshake`], and
//! [`basepass_ipc::Session`] so the browser extension service worker conducts X-Wing
//! (`X25519 + ML-KEM-768`) pairing, per-connection forward-secret session handshakes,
//! and XChaCha20-Poly1305 encrypted RPC framing over WebExtension Native Messaging
//! without touching raw cryptography in TypeScript.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use basepass_ipc::{
    ClientCredentials, ClientHandshake, ClientPairing, IpcRequest, PairingKey, Session, WireFrame,
    decode_frame, encode_frame,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::decode_b64_flexible;

/// Serialized representation of [`ClientCredentials`] returned to the extension after pairing
/// so it can persist pinned desktop credentials and initiate future handshakes.
#[derive(Serialize, Deserialize)]
struct SerializedClientCredentials {
    client_id: Uuid,
    label: String,
    pairing_key_b64: String,
    server_ek_fingerprint_b64: String,
}

impl SerializedClientCredentials {
    fn from_creds(creds: &ClientCredentials) -> Self {
        Self {
            client_id: creds.client_id,
            label: creds.label.clone(),
            pairing_key_b64: STANDARD_NO_PAD.encode(creds.pairing_key.expose_bytes()),
            server_ek_fingerprint_b64: STANDARD_NO_PAD.encode(creds.server_ek_fingerprint),
        }
    }

    fn into_creds(mut self) -> Result<ClientCredentials, String> {
        let key_bytes = decode_b64_flexible(&self.pairing_key_b64)?;
        self.pairing_key_b64.zeroize();
        let key_arr: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "invalid pairing_key length: expected 32 bytes".to_owned())?;
        let pairing_key = PairingKey::from_bytes(key_arr);

        let fp_bytes = decode_b64_flexible(&self.server_ek_fingerprint_b64)?;
        let server_ek_fingerprint: [u8; 32] = fp_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "invalid server_ek_fingerprint length: expected 32 bytes".to_owned())?;

        Ok(ClientCredentials {
            client_id: self.client_id,
            label: self.label,
            pairing_key,
            server_ek_fingerprint,
        })
    }
}

#[derive(Serialize)]
struct PairChallengeResult {
    sas_code: String,
    confirm_frame: WireFrame,
}

enum ClientState {
    Idle,
    Pairing(ClientPairing),
    Handshaking(ClientHandshake),
    Connected(Session),
}

/// Stateful browser-side IPC client managing X-Wing pairing, authenticated forward-secret
/// handshakes, and encrypted XChaCha20-Poly1305 RPC sessions with the BasePass desktop app.
///
/// All ephemeral KEM keys and session cipher keys are automatically zeroized on
/// [`Self::close`] and on `Drop`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub struct WasmIpcClient {
    state: ClientState,
    next_rpc_id: u64,
    last_rpc_id: u64,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
impl WasmIpcClient {
    /// Create a new idle [`WasmIpcClient`].
    #[cfg_attr(
        target_arch = "wasm32",
        wasm_bindgen::prelude::wasm_bindgen(constructor)
    )]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ClientState::Idle,
            next_rpc_id: 1,
            last_rpc_id: 0,
        }
    }

    /// Return the current client state label: `"idle"`, `"pairing"`, `"handshaking"`,
    /// `"connected"`, or `"closed"`.
    #[must_use]
    pub fn state_name(&self) -> String {
        match &self.state {
            ClientState::Idle => "idle".to_owned(),
            ClientState::Pairing(_) => "pairing".to_owned(),
            ClientState::Handshaking(_) => "handshaking".to_owned(),
            ClientState::Connected(session) => {
                if session.is_closed() {
                    "closed".to_owned()
                } else {
                    "connected".to_owned()
                }
            }
        }
    }

    /// Return `true` if an authenticated, open encrypted session is active.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        matches!(&self.state, ClientState::Connected(session) if !session.is_closed())
    }

    /// Return the 6-digit SAS pairing code (`"NNN-NNN"`) once `PairChallenge` has been processed.
    #[must_use]
    pub fn pairing_code(&self) -> Option<String> {
        match &self.state {
            ClientState::Pairing(pairing) => pairing.pairing_code().map(|code| code.formatted()),
            _ => None,
        }
    }

    /// Return the correlation ID assigned to the most recently sealed RPC request.
    #[must_use]
    pub fn last_request_id(&self) -> u64 {
        self.last_rpc_id
    }

    /// Return the next outbound encrypted frame sequence number if connected.
    #[must_use]
    pub fn next_send_seq(&self) -> Option<u64> {
        match &self.state {
            ClientState::Connected(session) if !session.is_closed() => {
                Some(session.next_send_seq())
            }
            _ => None,
        }
    }

    /// Return the next expected inbound encrypted frame sequence number if connected.
    #[must_use]
    pub fn next_recv_seq(&self) -> Option<u64> {
        match &self.state {
            ClientState::Connected(session) if !session.is_closed() => {
                Some(session.next_recv_seq())
            }
            _ => None,
        }
    }

    /// Immediately zeroize all active pairing, handshake, or session keys and return to `"idle"`.
    pub fn close(&mut self) {
        if let ClientState::Connected(mut session) =
            std::mem::replace(&mut self.state, ClientState::Idle)
        {
            session.close();
        }
        self.next_rpc_id = 1;
        self.last_rpc_id = 0;
    }

    /// Start a post-quantum X-Wing pairing ceremony for `client_label`.
    ///
    /// Returns the JSON-serialized `PairStart` [`WireFrame`] to send over Native Messaging.
    pub fn start_pairing(&mut self, client_label: &str) -> Result<String, String> {
        let (pairing, start_frame) =
            ClientPairing::start(client_label).map_err(|err| err.to_string())?;
        let json = serde_json::to_string(&start_frame)
            .map_err(|err| format!("failed to serialize PairStart frame: {err}"))?;
        self.close();
        self.state = ClientState::Pairing(pairing);
        Ok(json)
    }

    /// Process the desktop app's `PairChallenge` [`WireFrame`] JSON.
    ///
    /// Returns JSON `{"sas_code": "NNN-NNN", "confirm_frame": <WireFrame>}` so the extension
    /// displays the 6-digit SAS code and forwards `confirm_frame` to the desktop app.
    pub fn handle_pair_challenge(&mut self, challenge_frame_json: &str) -> Result<String, String> {
        let frame: WireFrame = serde_json::from_str(challenge_frame_json)
            .map_err(|err| format!("invalid PairChallenge wire frame JSON: {err}"))?;
        let ClientState::Pairing(pairing) = &mut self.state else {
            return Err("cannot handle PairChallenge: client is not pairing".to_owned());
        };
        let (code, confirm_frame) = pairing
            .handle_challenge(&frame)
            .map_err(|err| err.to_string())?;
        let out = PairChallengeResult {
            sas_code: code.formatted(),
            confirm_frame,
        };
        serde_json::to_string(&out)
            .map_err(|err| format!("failed to serialize PairChallenge result: {err}"))
    }

    /// Complete the pairing ceremony after receiving `PairComplete` [`WireFrame`] JSON.
    ///
    /// Transitions back to `"idle"` and returns serialized client credentials JSON to persist
    /// in extension storage for future [`Self::start_handshake`] calls.
    pub fn handle_pair_complete(&mut self, complete_frame_json: &str) -> Result<String, String> {
        let frame: WireFrame = serde_json::from_str(complete_frame_json)
            .map_err(|err| format!("invalid PairComplete wire frame JSON: {err}"))?;
        if !matches!(self.state, ClientState::Pairing(_)) {
            return Err("cannot handle PairComplete: client is not pairing".to_owned());
        }
        let ClientState::Pairing(pairing) = std::mem::replace(&mut self.state, ClientState::Idle)
        else {
            return Err("cannot handle PairComplete: client is not pairing".to_owned());
        };
        let creds = pairing
            .handle_complete(&frame)
            .map_err(|err| err.to_string())?;
        let mut serialized = SerializedClientCredentials::from_creds(&creds);
        let json = serde_json::to_string(&serialized)
            .map_err(|err| format!("failed to serialize client credentials: {err}"))?;
        serialized.pairing_key_b64.zeroize();
        Ok(json)
    }

    /// Start an authenticated, forward-secret per-connection X-Wing handshake using persisted
    /// client credentials JSON returned by [`Self::handle_pair_complete`].
    ///
    /// Returns the JSON-serialized `ClientHello` [`WireFrame`].
    pub fn start_handshake(&mut self, credentials_json: &str) -> Result<String, String> {
        let parsed: SerializedClientCredentials = serde_json::from_str(credentials_json)
            .map_err(|err| format!("invalid client credentials JSON ({:?})", err.classify()))?;
        let creds = parsed.into_creds()?;
        let (handshake, hello_frame) =
            ClientHandshake::start(&creds).map_err(|err| err.to_string())?;
        let json = serde_json::to_string(&hello_frame)
            .map_err(|err| format!("failed to serialize ClientHello frame: {err}"))?;
        self.close();
        self.state = ClientState::Handshaking(handshake);
        Ok(json)
    }

    /// Process `ServerHello` [`WireFrame`] JSON, authenticate the desktop server, establish an
    /// encrypted XChaCha20-Poly1305 [`Session`], and return the JSON-serialized `ClientFinish`
    /// [`WireFrame`].
    pub fn finish_handshake(&mut self, server_hello_frame_json: &str) -> Result<String, String> {
        let frame: WireFrame = serde_json::from_str(server_hello_frame_json)
            .map_err(|err| format!("invalid ServerHello wire frame JSON: {err}"))?;
        if !matches!(self.state, ClientState::Handshaking(_)) {
            return Err("cannot finish handshake: client is not handshaking".to_owned());
        }
        let ClientState::Handshaking(handshake) =
            std::mem::replace(&mut self.state, ClientState::Idle)
        else {
            return Err("cannot finish handshake: client is not handshaking".to_owned());
        };
        let (session, finish_frame) = handshake.finish(&frame).map_err(|err| err.to_string())?;
        let json = serde_json::to_string(&finish_frame)
            .map_err(|err| format!("failed to serialize ClientFinish frame: {err}"))?;
        self.state = ClientState::Connected(session);
        self.next_rpc_id = 1;
        self.last_rpc_id = 0;
        Ok(json)
    }

    /// Encrypt an [`IpcRequest`] JSON payload into an authenticated [`WireFrame`] JSON string,
    /// assigning the next monotonic RPC correlation ID.
    pub fn seal_request_json(&mut self, request_json: &str) -> Result<String, String> {
        let id = self.next_rpc_id;
        let out = self.seal_request_with_id_json(id, request_json)?;
        self.last_rpc_id = id;
        self.next_rpc_id = id.saturating_add(1);
        Ok(out)
    }

    /// Encrypt an [`IpcRequest`] JSON payload with an explicit correlation `id` into an
    /// authenticated [`WireFrame`] JSON string.
    pub fn seal_request_with_id_json(
        &mut self,
        id: u64,
        request_json: &str,
    ) -> Result<String, String> {
        let req: IpcRequest = serde_json::from_str(request_json)
            .map_err(|err| format!("invalid IPC request JSON ({:?})", err.classify()))?;
        let ClientState::Connected(session) = &mut self.state else {
            return Err("cannot seal IPC request: session is not connected".to_owned());
        };
        let frame = session
            .seal_request(id, &req)
            .map_err(|err| err.to_string())?;
        serde_json::to_string(&frame)
            .map_err(|err| format!("failed to serialize encrypted wire frame: {err}"))
    }

    /// Decrypt and authenticate an inbound [`WireFrame`] JSON string into a serialized
    /// [`basepass_ipc::RpcResponseEnvelope`] JSON string.
    pub fn open_response_json(&mut self, response_frame_json: &str) -> Result<String, String> {
        let frame: WireFrame = serde_json::from_str(response_frame_json)
            .map_err(|err| format!("invalid encrypted wire frame JSON: {err}"))?;
        let ClientState::Connected(session) = &mut self.state else {
            return Err("cannot open IPC response: session is not connected".to_owned());
        };
        let env = session
            .open_response(&frame)
            .map_err(|err| err.to_string())?;
        serde_json::to_string(&env)
            .map_err(|err| format!("failed to serialize IPC response envelope: {err}"))
    }

    /// Encrypt arbitrary plaintext bytes in the active session and wrap the resulting
    /// [`WireFrame`] in BasePass's 4-byte big-endian length-prefixed binary framing.
    pub fn seal_raw_bytes(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let ClientState::Connected(session) = &mut self.state else {
            return Err("cannot seal bytes: session is not connected".to_owned());
        };
        let frame = session
            .seal_bytes(plaintext)
            .map_err(|err| err.to_string())?;
        encode_frame(&frame).map_err(|err| err.to_string())
    }

    /// Decode a 4-byte big-endian length-prefixed binary [`WireFrame`] and decrypt its payload
    /// in the active session.
    pub fn open_raw_bytes(&mut self, framed_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let frame = decode_frame(framed_bytes).map_err(|err| err.to_string())?;
        let ClientState::Connected(session) = &mut self.state else {
            return Err("cannot open bytes: session is not connected".to_owned());
        };
        let plaintext = session.open_bytes(&frame).map_err(|err| err.to_string())?;
        Ok(plaintext.to_vec())
    }
}

impl Default for WasmIpcClient {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WasmIpcClient {
    fn drop(&mut self) {
        self.close();
    }
}

impl fmt::Debug for WasmIpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmIpcClient")
            .field("state", &self.state_name())
            .field("next_rpc_id", &self.next_rpc_id)
            .finish()
    }
}

/// Encode a JSON-serialized [`WireFrame`] into BasePass's 4-byte big-endian length-prefixed
/// binary wire format (enforcing [`basepass_ipc::MAX_FRAME_BYTES`] = 1 MiB).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn encode_wire_frame(frame_json: &str) -> Result<Vec<u8>, String> {
    let frame: WireFrame = serde_json::from_str(frame_json)
        .map_err(|err| format!("invalid wire frame JSON: {err}"))?;
    encode_frame(&frame).map_err(|err| err.to_string())
}

/// Decode a 4-byte big-endian length-prefixed binary [`WireFrame`] into JSON.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn decode_wire_frame(framed_bytes: &[u8]) -> Result<String, String> {
    let frame = decode_frame(framed_bytes).map_err(|err| err.to_string())?;
    serde_json::to_string(&frame).map_err(|err| format!("failed to serialize wire frame: {err}"))
}
