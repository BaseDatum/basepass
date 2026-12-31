// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Versioned JSON wire frames and RPC message types for Arxiph local IPC.
//!
//! - Outer transport frames ([`WireFrame`]) carry `"v": 1` and an internally tagged
//!   `"op"` discriminator ([`WirePayload`]).
//! - Encrypted RPC payloads ([`RpcRequestEnvelope`] / [`RpcResponseEnvelope`]) carry
//!   `"v": 1`, a correlation `id`, and an [`IpcRequest`] / [`IpcResponse`] enum tagged
//!   with `#[serde(tag = "op", rename_all = "snake_case")]`.
//! - Vault, item, folder, and client IDs travel as hyphenated [`Uuid`] strings so
//!   `arxiph-ipc` never depends on `arxiph-core`.

use arxiph_crypto::secret::{SecretString, serde_helpers as crypto_secret_serde};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::IpcErrorCode;
use crate::{PROTOCOL_VERSION, serde_secret};

/// Wire-level item type discriminator aliasing [`arxiph_crypto::ItemType`] without
/// coupling `arxiph-ipc` to `arxiph-core`.
pub use arxiph_crypto::ItemType as IpcItemType;

/// Method requested to unlock one or more Arxiph vaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnlockMethod {
    /// Request desktop biometric unlock (Touch ID, Windows Hello, Polkit/fprintd).
    Biometric {
        /// Optional human-readable reason shown in the OS biometric prompt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt: Option<String>,
    },
    /// Unlock using a master passphrase supplied by the client (e.g., `arx` CLI).
    Passphrase {
        /// Master passphrase (redacted in `Debug`, zeroized on drop).
        #[serde(with = "crypto_secret_serde::secret_string")]
        passphrase: SecretString,
    },
    /// Ask the desktop app to present its interactive unlock UI.
    Interactive,
}

/// Filter parameters for [`IpcRequest::ItemQuery`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemQueryFilter {
    /// Match items associated with this URI / origin (e.g. `https://example.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Case-insensitive substring search over title / username / tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Restrict results to one item type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_type: Option<IpcItemType>,
    /// Restrict results to one folder UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<Uuid>,
    /// Maximum number of summaries to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Non-secret item summary returned by [`IpcResponse::ItemQueryResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    pub vault_id: Uuid,
    pub item_id: Uuid,
    pub item_type: IpcItemType,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub has_passkey: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<Uuid>,
    pub updated_at_unix_secs: u64,
}

/// Custom field inside an [`ItemPayload`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemField {
    pub name: String,
    /// Whether the field is concealed / secret.
    pub secret: bool,
    /// Field value (stored in [`SecretString`] so concealed fields are always redacted).
    #[serde(with = "crypto_secret_serde::secret_string")]
    pub value: SecretString,
}

/// Full item payload returned by [`IpcResponse::ItemDetail`].
///
/// All secret fields live in [`SecretString`] and are redacted in `Debug`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemPayload {
    pub summary: ItemSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crypto_secret_serde::opt_secret_string"
    )]
    pub password: Option<SecretString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crypto_secret_serde::opt_secret_string"
    )]
    pub notes: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ItemField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
}

/// Per-seat secret access mode transmitted over IPC (`use_only` by default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatAccessMode {
    /// Default: the agent can use credentials through Arxiph's local proxy or SSH agent without
    /// receiving raw secret values.
    #[default]
    UseOnly,
    /// The agent may request plaintext secret values (subject to scope and owner approval).
    Reveal,
}

impl SeatAccessMode {
    /// Return the canonical `snake_case` wire identifier (`"use_only"` or `"reveal"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseOnly => "use_only",
            Self::Reveal => "reveal",
        }
    }

    /// Return `true` when this seat is restricted to proxy/SSH use without revealing values.
    #[must_use]
    pub const fn is_use_only(self) -> bool {
        matches!(self, Self::UseOnly)
    }

    /// Return `true` when this seat is permitted to request plaintext secret values.
    #[must_use]
    pub const fn allows_reveal(self) -> bool {
        matches!(self, Self::Reveal)
    }
}

/// Single secret field an AI agent seat requests to disclose via explicit owner approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentDisclosureField {
    Username,
    Password,
    Totp,
    ApiSecret,
    SshPublicKey,
    CustomField { label: String },
}

/// WebAuthn user verification requirement for passkey requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserVerificationRequirement {
    Required,
    #[default]
    Preferred,
    Discouraged,
}

/// Top-level IPC request enum (`#[serde(tag = "op")]`).
///
/// **Security note:** Variants carrying secrets (e.g. `Unlock`, `ClipboardCopy`) MUST
/// only be serialized inside an authenticated [`crate::Session`] that encrypts and
/// zeroizes the JSON buffer immediately.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Check liveness and report the running app's protocol version.
    Ping,

    /// Query vault lock state and unlocked vault IDs.
    Status,

    /// Unlock one vault (or all configured vaults when `vault_id` is `None`).
    Unlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<Uuid>,
        method: UnlockMethod,
    },

    /// Lock one vault (or all unlocked vaults when `vault_id` is `None`).
    Lock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<Uuid>,
    },

    /// Query non-secret item summaries matching `filter`.
    ItemQuery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<Uuid>,
        #[serde(default)]
        filter: ItemQueryFilter,
    },

    /// Fetch a single item by `(vault_id, item_id)`.
    ItemGet {
        vault_id: Uuid,
        item_id: Uuid,
        /// Request decrypted secret fields (may trigger a desktop approval prompt).
        #[serde(default)]
        include_secrets: bool,
        /// Optional active AI agent seat grant ID or label (enforces `UseOnly` vs `Reveal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seat_id: Option<String>,
    },

    /// Compute the current TOTP code for an item.
    TotpCode {
        vault_id: Uuid,
        item_id: Uuid,
        /// Optional active AI agent seat grant ID or label (enforces `UseOnly` vs `Reveal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seat_id: Option<String>,
    },

    /// Create a WebAuthn passkey (`MakeCredential`).
    PasskeyCreate {
        origin: String,
        rp_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rp_name: Option<String>,
        user_id_b64: String,
        user_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_display_name: Option<String>,
        #[serde(default)]
        challenge_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_data_hash_b64: Option<String>,
        /// Ordered list of requested COSE algorithm identifiers (e.g. `-7` ES256, `-8` EdDSA).
        pub_key_cred_params: Vec<i32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_credential_ids_b64: Vec<String>,
        #[serde(default)]
        user_verification: UserVerificationRequirement,
        #[serde(default = "default_true")]
        discoverable: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prf_eval_first_b64: Option<String>,
    },

    /// Assert a WebAuthn passkey (`GetAssertion`).
    PasskeyGet {
        origin: String,
        rp_id: String,
        #[serde(default)]
        challenge_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_data_hash_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow_credential_ids_b64: Vec<String>,
        #[serde(default)]
        user_verification: UserVerificationRequirement,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prf_eval_first_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prf_eval_second_b64: Option<String>,
    },

    /// Copy a secret value to the OS clipboard with concealed/sensitive metadata and auto-clear.
    ClipboardCopy {
        #[serde(with = "crypto_secret_serde::secret_string")]
        value: SecretString,
        #[serde(default = "default_true")]
        concealed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clear_after_secs: Option<u32>,
    },

    /// Sign an OpenSSH authentication or Git commit payload using a vault SSH key.
    SshSign {
        vault_id: Uuid,
        item_id: Uuid,
        key_fingerprint: String,
        data_b64: String,
        #[serde(default)]
        flags: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },

    /// Request explicit, single-field, fail-closed owner approval for an AI agent seat.
    ApproveAgentDisclosure {
        vault_id: Uuid,
        item_id: Uuid,
        grant_id: String,
        seat_label: String,
        field: AgentDisclosureField,
        reason: String,
        is_cloud_model: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cloud_warning: Option<String>,
        #[serde(default)]
        access_mode: SeatAccessMode,
    },
}

/// Top-level IPC response enum (`#[serde(tag = "op")]`).
///
/// **Security note:** Variants carrying secrets (`ItemDetail`, `TotpCode`, PRF outputs)
/// MUST only be serialized inside an authenticated [`crate::Session`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcResponse {
    /// Response to [`IpcRequest::Ping`].
    Pong { protocol_version: u16 },

    /// Response to [`IpcRequest::Status`].
    Status {
        locked: bool,
        unlocked_vault_ids: Vec<Uuid>,
        protocol_version: u16,
        app_version: String,
    },

    /// Response to [`IpcRequest::Unlock`].
    Unlocked { vault_ids: Vec<Uuid> },

    /// Response to [`IpcRequest::Lock`].
    Locked,

    /// Response to [`IpcRequest::ItemQuery`].
    ItemQueryResult { items: Vec<ItemSummary> },

    /// Response to [`IpcRequest::ItemGet`].
    ItemDetail { item: ItemPayload },

    /// Response to [`IpcRequest::TotpCode`].
    TotpCode {
        #[serde(with = "crypto_secret_serde::secret_string")]
        code: SecretString,
        remaining_secs: u32,
        period_secs: u32,
    },

    /// Response to [`IpcRequest::PasskeyCreate`].
    PasskeyCreated {
        credential_id_b64: String,
        attestation_object_b64: String,
        client_data_json_b64: String,
        public_key_b64: String,
        algorithm: i32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        transports: Vec<String>,
        #[serde(default)]
        prf_enabled: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crypto_secret_serde::opt_secret_string"
        )]
        prf_first_b64: Option<SecretString>,
    },

    /// Response to [`IpcRequest::PasskeyGet`].
    PasskeyAssertion {
        credential_id_b64: String,
        authenticator_data_b64: String,
        client_data_json_b64: String,
        signature_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_handle_b64: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crypto_secret_serde::opt_secret_string"
        )]
        prf_first_b64: Option<SecretString>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crypto_secret_serde::opt_secret_string"
        )]
        prf_second_b64: Option<SecretString>,
    },

    /// Response to [`IpcRequest::ClipboardCopy`].
    ClipboardCopied {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clear_after_secs: Option<u32>,
    },

    /// Response to [`IpcRequest::SshSign`].
    SshSigned {
        algorithm: String,
        signature_b64: String,
    },

    /// Owner approved single-field agent disclosure; carries ONLY the requested field.
    AgentDisclosureApproved {
        #[serde(with = "crypto_secret_serde::secret_string")]
        value: SecretString,
        /// Remaining validity seconds when `field == AgentDisclosureField::Totp`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp_remaining_secs: Option<u32>,
        /// Period seconds when `field == AgentDisclosureField::Totp`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp_period_secs: Option<u32>,
        /// Single-use disclosure lease TTL in seconds.
        lease_ttl_secs: u64,
    },

    /// Structured protocol or application error.
    Error { code: IpcErrorCode, message: String },
}

/// Versioned request envelope encrypted inside an authenticated [`crate::Session`] frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequestEnvelope {
    /// Wire protocol version (`"v": 1`).
    pub v: u16,
    /// Caller-chosen monotonic request correlation ID.
    pub id: u64,
    /// The IPC request payload (`#[serde(tag = "op")]`).
    pub payload: IpcRequest,
}

impl RpcRequestEnvelope {
    /// Construct a versioned request envelope using [`PROTOCOL_VERSION`].
    #[must_use]
    pub const fn new(id: u64, payload: IpcRequest) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            payload,
        }
    }
}

/// Versioned response envelope encrypted inside an authenticated [`crate::Session`] frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponseEnvelope {
    /// Wire protocol version (`"v": 1`).
    pub v: u16,
    /// Matching request correlation ID.
    pub id: u64,
    /// The IPC response payload (`#[serde(tag = "op")]`).
    pub payload: IpcResponse,
}

impl RpcResponseEnvelope {
    /// Construct a versioned response envelope using [`PROTOCOL_VERSION`].
    #[must_use]
    pub const fn new(id: u64, payload: IpcResponse) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            payload,
        }
    }
}

/// Outer unencrypted transport frame exchanged on the local socket / named pipe.
///
/// Always carries `"v": 1` and an `"op"` tag. Never carries plaintext secrets: all
/// vault RPCs travel inside [`WirePayload::Encrypted`] ciphertext frames after the
/// post-quantum X-Wing handshake completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFrame {
    /// Wire protocol version (must equal [`PROTOCOL_VERSION`] = `1`).
    pub v: u16,
    /// Outer handshake, pairing, encrypted data, or error payload.
    #[serde(flatten)]
    pub payload: WirePayload,
}

impl WireFrame {
    /// Wrap a [`WirePayload`] in a version-1 [`WireFrame`].
    #[must_use]
    pub const fn new(payload: WirePayload) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            payload,
        }
    }

    /// Construct a version-1 transport error frame.
    #[must_use]
    pub fn error(code: IpcErrorCode, message: impl Into<String>) -> Self {
        Self::new(WirePayload::Error {
            code,
            message: message.into(),
        })
    }
}

/// Outer transport frame operations (`#[serde(tag = "op")]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WirePayload {
    // --- Pairing ceremony (X-Wing PQ KEM + desktop SAS confirmation) ---
    /// Client -> Server: initiate pairing with an ephemeral X-Wing encapsulation key.
    PairStart {
        /// Key-encapsulation algorithm ID ([`crate::KEM_ALG_XWING_V1`] = `0x01`).
        alg_id: u8,
        /// Fresh UUID identifying this client installation.
        client_id: Uuid,
        /// Human-readable client label shown in the desktop approval modal.
        client_label: String,
        /// Ephemeral X-Wing encapsulation key (1,216 bytes, base64).
        #[serde(with = "serde_secret::bytes_b64")]
        client_ek: Vec<u8>,
        /// Fresh 32-byte client nonce (base64).
        #[serde(with = "serde_secret::array32_b64")]
        client_nonce: [u8; 32],
    },

    /// Server -> Client: encapsulate shared secret to `client_ek` and bind server identity.
    PairChallenge {
        /// Key-encapsulation algorithm ID ([`crate::KEM_ALG_XWING_V1`] = `0x01`).
        alg_id: u8,
        /// Server's X-Wing encapsulation key (1,216 bytes, base64).
        #[serde(with = "serde_secret::bytes_b64")]
        server_ek: Vec<u8>,
        /// Fresh 32-byte server nonce (base64).
        #[serde(with = "serde_secret::array32_b64")]
        server_nonce: [u8; 32],
        /// X-Wing KEM ciphertext encapsulated to `client_ek` (1,120 bytes, base64).
        #[serde(with = "serde_secret::bytes_b64")]
        kem_ct: Vec<u8>,
        /// Server BLAKE3 keyed-hash proving possession of the derived pairing key (32 bytes, base64).
        #[serde(with = "serde_secret::array32_b64")]
        server_mac: [u8; 32],
    },

    /// Client -> Server: prove decapsulation and confirm the pairing transcript.
    PairConfirm {
        /// Client UUID from `PairStart`.
        client_id: Uuid,
        /// Client BLAKE3 keyed-hash over the pairing transcript (32 bytes, base64).
        #[serde(with = "serde_secret::array32_b64")]
        client_mac: [u8; 32],
    },

    /// Server -> Client: pairing was explicitly approved by the desktop user and pinned in the vault.
    PairComplete {
        /// Pinned client UUID.
        client_id: Uuid,
        /// BLAKE3 fingerprint of `alg_id || server_ek` (32 bytes, base64).
        #[serde(with = "serde_secret::array32_b64")]
        server_ek_fingerprint: [u8; 32],
    },

    // --- Authenticated session handshake (per-connection forward-secret X-Wing) ---
    /// Client -> Server: start an authenticated session using a pinned `client_id`.
    ClientHello {
        /// Key-encapsulation algorithm ID ([`crate::KEM_ALG_XWING_V1`] = `0x01`).
        alg_id: u8,
        /// Pinned client UUID.
        client_id: Uuid,
        /// Fresh 32-byte client nonce (base64).
        #[serde(with = "serde_secret::array32_b64")]
        client_nonce: [u8; 32],
        /// Fresh per-connection ephemeral X-Wing encapsulation key (1,216 bytes, base64).
        #[serde(with = "serde_secret::bytes_b64")]
        client_eph_ek: Vec<u8>,
        /// Pre-handshake BLAKE3 keyed-hash under the pinned pairing key (32 bytes, base64).
        #[serde(with = "serde_secret::array32_b64")]
        hello_mac: [u8; 32],
    },

    /// Server -> Client: X-Wing encapsulation to `client_eph_ek` plus server key confirmation.
    ServerHello {
        /// Key-encapsulation algorithm ID ([`crate::KEM_ALG_XWING_V1`] = `0x01`).
        alg_id: u8,
        /// Fresh 32-byte server nonce (base64).
        #[serde(with = "serde_secret::array32_b64")]
        server_nonce: [u8; 32],
        /// X-Wing KEM ciphertext encapsulated to `client_eph_ek` (1,120 bytes, base64).
        #[serde(with = "serde_secret::bytes_b64")]
        kem_ct: Vec<u8>,
        /// Server finish MAC under derived `s2c_key` (32 bytes, base64).
        #[serde(with = "serde_secret::array32_b64")]
        server_finish_mac: [u8; 32],
    },

    /// Client -> Server: client key confirmation completing the mutual handshake.
    ClientFinish {
        /// Client finish MAC under derived `c2s_key` (32 bytes, base64).
        #[serde(with = "serde_secret::array32_b64")]
        client_finish_mac: [u8; 32],
    },

    // --- Established encrypted transport frame ---
    /// Authenticated XChaCha20-Poly1305 encrypted RPC frame.
    Encrypted {
        /// AEAD algorithm ID ([`crate::AEAD_ALG_XCHACHA20_POLY1305_V1`] = `0x01`).
        aead_id: u8,
        /// Strictly monotonic per-direction frame sequence number (starts at `0`).
        seq: u64,
        /// XChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag (base64).
        #[serde(with = "serde_secret::bytes_b64")]
        ct: Vec<u8>,
    },

    /// Unencrypted protocol-level error (used before session establishment or on fatal error).
    Error { code: IpcErrorCode, message: String },
}

const fn default_true() -> bool {
    true
}
