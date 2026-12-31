// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated local IPC wire protocol for Arxiph.
//!
//! Defines versioned 4-byte big-endian length-prefixed JSON frames exchanged between the
//! desktop Rune app, the `arxiph` CLI, the browser native messaging host, the OpenSSH
//! agent bridge, and OS passkey plugins over authenticated local sockets or Windows named
//! pipes.
//!
//! ## Post-quantum security
//! - Pairing and per-connection forward-secret key agreement use **X-Wing**
//!   (`X25519 + ML-KEM-768`, rejecting non-contributory X25519 points), tagged with
//!   [`KEM_ALG_XWING_V1`] (`0x01`).
//! - Session encryption uses **XChaCha20-Poly1305** with 256-bit directional keys and
//!   strict monotonic 64-bit counter nonces, tagged with [`AEAD_ALG_XCHACHA20_POLY1305_V1`]
//!   (`0x01`).
//! - Key derivation and transcript MACs use **BLAKE3**.
//! - This crate is `#![forbid(unsafe_code)]`, sans-I/O, and `wasm32`-clean.

#![forbid(unsafe_code)]

pub mod codec;
pub mod crypto;
pub mod error;
pub mod messages;
pub mod pairing;
pub mod session;

mod serde_secret;

/// Current Arxiph local IPC wire protocol version (`"v": 1`).
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum serialized JSON payload size of one IPC frame (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Algorithm ID byte for X-Wing (`X25519 + ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-09`).
pub const KEM_ALG_XWING_V1: u8 = 0x01;

/// Algorithm ID byte for XChaCha20-Poly1305 (256-bit key, 192-bit counter+salt nonce).
pub const AEAD_ALG_XCHACHA20_POLY1305_V1: u8 = 0x01;

/// Algorithm ID byte for BLAKE3 KDF and keyed MAC.
pub const KDF_ALG_BLAKE3_V1: u8 = 0x01;

pub use arxiph_crypto::secret::{
    ExposeSecret, ExposeSecretMut, SecretBox, SecretBytes, SecretString, secret_bytes,
};
pub use codec::{
    FrameDecoder, LENGTH_PREFIX_BYTES, decode_frame, decode_json_frame, decode_payload,
    encode_frame, encode_json_frame, encode_raw_payload, parse_length_prefix,
};
pub use crypto::{
    ClientCredentials, InMemoryPairedClientStore, PairedClientRecord, PairedClientStore,
    PairingCode, PairingKey, XWingKeypair, XWingPublicKey, generate_client_id,
    server_ek_fingerprint,
};
pub use error::{IpcError, IpcErrorCode};
pub use messages::{
    AgentDisclosureField, IpcItemType, IpcRequest, IpcResponse, ItemField, ItemPayload,
    ItemQueryFilter, ItemSummary, RpcRequestEnvelope, RpcResponseEnvelope, SeatAccessMode,
    UnlockMethod, UserVerificationRequirement, WireFrame, WirePayload,
};
pub use pairing::{
    ClientPairing, DEFAULT_PAIRING_TTL_SECS, MAX_CLIENT_LABEL_BYTES, PendingPairingPrompt,
    ServerPairing,
};
pub use session::{ClientHandshake, ServerHandshake, Session, SessionRole};
