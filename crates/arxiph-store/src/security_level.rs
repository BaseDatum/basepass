// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault security level management (`Standard` vs `CNSA 2.0`), participant compatibility
//! enforcement, level-change key re-wrapping, and signed vault export verification.
//!
//! - New vaults default to [`SecurityLevel::Cnsa2`] (`ML-KEM-1024` `alg_id = 0x02`,
//!   `ML-DSA-87` `alg_id = 0x12`).
//! - Changing a vault's security level first verifies every enrolled device, agent seat, and
//!   shared-vault member can meet the target level. If any participant cannot, the change is
//!   refused with [`StoreError::IncompatibleParticipants`] listing every blocking participant
//!   by label and ID until re-enrolled.
//! - On an accepted change, `VaultItemKey` is rotated (`key_version + 1`), every item's
//!   `wrapped_item_key` is re-wrapped under the new `VaultItemKey`, `vault_meta.security_level`
//!   is updated, attested [`VaultKeyHandoffEnvelope`]s are sealed for all enrolled participants
//!   at the target level's wrap and signature algorithms, and a metadata-only
//!   [`ActivityAction::SecurityLevelChanged`] event is recorded.
//! - Shared vaults converge to the stricter level (`Cnsa2` dominates `Standard`) via both
//!   [`effective_shared_vault_security_level`] and the `vault_meta.security_level` CRDT rank table.

use arxiph_core::ids::{AttachmentId, ItemId, VaultId};
use arxiph_crypto::recipient::{
    RecipientPublicKey, RecipientSecretKey, RecipientWrappedKey, unwrap_from_recipient,
    wrap_for_recipient,
};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_crypto::signature::{
    VaultSignature, VaultSigningKey, VaultVerifyingKey, sign_vault, verify_vault,
};
use arxiph_crypto::{
    CryptoError, SecurityLevel, VaultItemKey, VaultKey, derive_vault_item_key, wrap_item_key_with,
};
use privatebase::{QueryRowExt as _, SyncEngineError, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::activity::{self, ActivityAction, ActivityEvent};
use crate::error::StoreError;
use crate::vault::{ArxiphVault, new_uuid_v7, u64_to_i64};

/// Signature context for [`VaultKeyHandoffEnvelope`] attestations.
pub const LEVEL_HANDOFF_SIG_CONTEXT: &str = "arxiph.v2.security-level.handoff";

/// Signature context for [`SignedVaultExport`] manifests.
pub const VAULT_EXPORT_SIG_CONTEXT: &str = "arxiph.v2.vault-export.manifest";

/// Probed post-quantum capability posture reported by the currently pinned Private Base SDK.
///
/// Rather than hard-coding pending items in UI code, Arxiph derives each status from what the
/// pinned `privatebase` / `sealed-envelope` crates expose so re-pinning Private Base once
/// upstream PQ transport / ratchet features land updates the Quantum exposure view cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateBasePqPosture {
    /// `true` when `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN` exceeds 64-byte
    /// classical Ed25519 (indicating PQ/hybrid per-frame ratchet signatures).
    pub ratchet_frame_pq: bool,
    /// `true` when the pinned `privatebase` SDK exposes and enforces relay wire v6+ hybrid/PQ
    /// handshakes with zero classical TLS fallback.
    pub relay_strict_pq_handshake: bool,
    /// `true` when the pinned `privatebase` SDK exposes a strict hybrid/PQ-only `iroh` P2P
    /// transport policy and PQ peer identity.
    pub iroh_strict_pq_transport: bool,
}

/// Probe the currently pinned Private Base SDK crates for post-quantum transport and ratchet
/// capabilities.
///
/// Every flag is derived live from what the pinned Private Base crates actually expose (never
/// hard-coded):
/// - `ratchet_frame_pq`: `sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN > 64`.
/// - `relay_strict_pq_handshake`: verifies that `relay-server` enforces wire protocol v6+
///   (`HelloV6` hybrid peer proofs), and that `sync-engine`'s `RelayTlsPolicy`,
///   `virtual-device-protocol`'s `ClientTlsConfig`, and `sync-engine`'s first-party HTTP TLS
///   (`HttpTlsPolicy::FirstPartyPqOnlyTls13`) all construct `rustls::ClientConfig`s with
///   post-quantum-only `kx_groups` (zero classical fallback) and TLS 1.3-only cipher suites.
/// - `iroh_strict_pq_transport`: verifies that `sealed_envelope::tls::pq_only_provider()` (the
///   exact `CryptoProvider` attached unconditionally by `peer-transport-iroh::IrohTransport`)
///   offers only post-quantum/hybrid `kx_groups` and TLS 1.3-only cipher suites.
#[must_use]
pub fn probe_private_base_pq_posture() -> PrivateBasePqPosture {
    static CACHED: std::sync::OnceLock<PrivateBasePqPosture> = std::sync::OnceLock::new();
    *CACHED.get_or_init(compute_private_base_pq_posture)
}

#[cfg(feature = "sync")]
fn is_pq_only_tls13_provider(provider: &rustls::crypto::CryptoProvider) -> bool {
    !provider.kx_groups.is_empty()
        && provider.kx_groups.iter().all(|group| {
            matches!(
                group.name(),
                rustls::NamedGroup::X25519MLKEM768
                    | rustls::NamedGroup::secp256r1MLKEM768
                    | rustls::NamedGroup::secp384r1MLKEM1024
                    | rustls::NamedGroup::MLKEM768
                    | rustls::NamedGroup::MLKEM1024
            )
        })
        && !provider.cipher_suites.is_empty()
        && provider
            .cipher_suites
            .iter()
            .all(|suite| suite.tls13().is_some())
}

fn compute_private_base_pq_posture() -> PrivateBasePqPosture {
    let ratchet_frame_pq = arxiph_crypto::sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN
        > arxiph_crypto::ED25519_SIGNATURE_LEN;

    #[cfg(feature = "sync")]
    let (relay_strict_pq_handshake, iroh_strict_pq_transport) = {
        let relay_v6 =
            relay_server::RELAY_PROTOCOL_VERSION_CURRENT >= relay_server::RELAY_PROTOCOL_VERSION_V6;
        let relay_tls_pq_only =
            privatebase::sync_engine::relay_bridge_tls::RelayTlsPolicy::default()
                .build_client_tls_config()
                .ok()
                .and_then(|tls| tls.build_client_config().ok())
                .is_some_and(|cfg| is_pq_only_tls13_provider(cfg.crypto_provider()));
        let vd_tls_pq_only = virtual_device_protocol::tls::ClientTlsConfig::with_webpki_roots()
            .build_client_config()
            .is_ok_and(|cfg| is_pq_only_tls13_provider(cfg.crypto_provider()));
        let http_tls_pq_only = privatebase::sync_engine::http_tls::build_http_tls_config(
            privatebase::sync_engine::http_tls::HttpTlsPolicy::FirstPartyPqOnlyTls13,
        )
        .is_ok_and(|cfg| is_pq_only_tls13_provider(cfg.crypto_provider()));

        // `IrohTransport::bind_with_options_and_addr` unconditionally attaches
        // `sealed_envelope::tls::pq_only_provider()` (re-exported by `relay_server::pq_only_provider`),
        // verified end-to-end by `IrohTransport::configured_kx_groups()` in loopback tests.
        let iroh_pq_provider_only = is_pq_only_tls13_provider(&relay_server::pq_only_provider());

        (
            relay_v6 && relay_tls_pq_only && vd_tls_pq_only && http_tls_pq_only,
            iroh_pq_provider_only,
        )
    };

    #[cfg(not(feature = "sync"))]
    let (relay_strict_pq_handshake, iroh_strict_pq_transport) = (false, false);

    PrivateBasePqPosture {
        ratchet_frame_pq,
        relay_strict_pq_handshake,
        iroh_strict_pq_transport,
    }
}

/// Validate Private Base sync transport endpoints before opening or joining a synced vault in
/// `CNSA 2.0` or explicit `require_pq_transport` mode.
///
/// - When `options.network_enabled` is `false`, returns `Ok(())` immediately (offline local vault).
/// - In `CNSA 2.0` or `require_pq_transport` mode:
///   - Ensures the Private Base `rustls` `aws-lc-rs` crypto provider is installed.
///   - Refuses non-loopback plaintext relay URLs (`tcp://`, `http://`, `ws://`, bare `host:port`)
///     and non-loopback plaintext Virtual Device endpoints (`tcp://`).
///   - When `require_pq_transport` is `true`, additionally verifies the pinned SDK enforces strict
///     PQ TLS + relay v6 and refuses plaintext relay/Virtual Device URLs even on loopback.
pub fn validate_sync_transport_policy(
    security_level: SecurityLevel,
    require_pq_transport: bool,
    options: &privatebase::Options,
) -> Result<(), StoreError> {
    if !options.network_enabled {
        return Ok(());
    }
    if security_level != SecurityLevel::Cnsa2 && !require_pq_transport {
        return Ok(());
    }

    #[cfg(feature = "sync")]
    {
        use privatebase::sync_engine::relay_bridge_tls::{
            RelayTlsPolicy, ResolvedRelayDial, is_loopback_host, resolve_relay_dial,
        };
        use privatebase::sync_engine::{
            RelayUrl, VirtualDeviceTransport, ensure_crypto_provider, parse_virtual_device_endpoint,
        };

        ensure_crypto_provider();

        let posture = probe_private_base_pq_posture();
        if require_pq_transport
            && (!posture.relay_strict_pq_handshake || !posture.iroh_strict_pq_transport)
        {
            return Err(StoreError::Validation(
                "strict PQ sync transport (require_pq_transport) requested, but pinned Private Base SDK does not report strict PQ TLS/v6 transport capabilities".to_owned(),
            ));
        }

        if let Some(raw_relay) = options
            .relay_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let strict_policy = RelayTlsPolicy {
                allow_insecure_plaintext_dev: false,
                is_production: true,
                ..RelayTlsPolicy::default()
            };
            let resolved =
                resolve_relay_dial(&RelayUrl(raw_relay.to_owned()), None, &strict_policy).map_err(
                    |err| {
                        StoreError::Validation(format!(
                            "strict PQ transport policy refused relay endpoint '{raw_relay}': {err}"
                        ))
                    },
                )?;
            if require_pq_transport && matches!(resolved, ResolvedRelayDial::Plaintext { .. }) {
                return Err(StoreError::Validation(format!(
                    "strict PQ transport policy (require_pq_transport) refused plaintext relay endpoint '{raw_relay}'; use tls://, privatebase+tls://, https://, or wss://"
                )));
            }
        }

        if let Some(raw_vd) = options
            .virtual_device
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let parsed = parse_virtual_device_endpoint(raw_vd).map_err(|err| {
                StoreError::Validation(format!("invalid Virtual Device endpoint '{raw_vd}': {err}"))
            })?;
            if parsed.transport == VirtualDeviceTransport::TcpPlain {
                if require_pq_transport {
                    return Err(StoreError::Validation(format!(
                        "strict PQ transport policy (require_pq_transport) refused plaintext Virtual Device endpoint '{raw_vd}'; use tls://"
                    )));
                }
                if !is_loopback_host(&parsed.host) {
                    return Err(StoreError::Validation(format!(
                        "CNSA 2.0 strict transport policy refused non-loopback plaintext Virtual Device endpoint '{raw_vd}'; use tls://"
                    )));
                }
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "sync"))]
    {
        if require_pq_transport {
            return Err(StoreError::Validation(
                "strict PQ sync transport (require_pq_transport) requires the `sync` feature"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Current format version for [`SignedVaultExport`].
pub const SIGNED_VAULT_EXPORT_FORMAT_V1: u32 = 1;

/// Role of an enrolled participant evaluated during a vault security-level change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantKind {
    Device,
    AgentSeat,
    Member,
}

impl ParticipantKind {
    /// Human-readable participant role label.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::AgentSeat => "agent seat",
            Self::Member => "member",
        }
    }
}

/// Enrolled device, agent seat, or shared-vault member participating in a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledParticipant {
    /// Stable participant identifier (device hex id, seat id, or member id).
    pub id: String,
    /// Human-readable label shown when listing incompatible participants.
    pub label: String,
    /// Whether this participant is a device, agent seat, or shared-vault member.
    pub kind: ParticipantKind,
    /// Participant's current post-quantum recipient wrapping public key.
    pub wrap_public_key: RecipientPublicKey,
    /// Highest [`SecurityLevel`] supported by this participant's enrolled credentials.
    pub max_supported_level: SecurityLevel,
}

impl EnrolledParticipant {
    /// Construct a new [`EnrolledParticipant`] inferring `max_supported_level` from
    /// `wrap_public_key` (falling back to `Standard` if the key is invalid).
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        kind: ParticipantKind,
        wrap_public_key: RecipientPublicKey,
    ) -> Self {
        let max_supported_level = wrap_public_key
            .security_level()
            .unwrap_or(SecurityLevel::Standard);
        Self {
            id: id.into(),
            label: label.into(),
            kind,
            wrap_public_key,
            max_supported_level,
        }
    }

    /// Return `true` if this participant's declared capability and recipient key satisfy `target`.
    #[must_use]
    pub fn supports(&self, target: SecurityLevel) -> bool {
        if !self.max_supported_level.meets(target) {
            return false;
        }
        if self.wrap_public_key.validate().is_err() {
            return false;
        }
        self.wrap_public_key
            .security_level()
            .is_ok_and(|key_level| key_level.meets(target))
    }

    /// Return a human-readable incompatibility summary when this participant cannot meet `target`.
    #[must_use]
    pub fn incompatibility_reason(&self, target: SecurityLevel) -> Option<String> {
        if self.wrap_public_key.validate().is_err() {
            if self.wrap_public_key.public_key.is_empty() {
                return Some(format!(
                    "{} '{}' ({}) has no enrolled {} recipient key; re-enrol at {}",
                    self.kind.as_label(),
                    self.label,
                    self.id,
                    target.display_label(),
                    target.display_label()
                ));
            }
            return Some(format!(
                "{} '{}' ({}) has an invalid recipient key; re-enrol at {}",
                self.kind.as_label(),
                self.label,
                self.id,
                target.display_label()
            ));
        }
        let key_level = self
            .wrap_public_key
            .security_level()
            .unwrap_or(SecurityLevel::Standard);
        if !self.max_supported_level.meets(target) || !key_level.meets(target) {
            return Some(format!(
                "{} '{}' ({}) is enrolled at {} (alg 0x{:02x}) and must be re-enrolled for {} (alg 0x{:02x})",
                self.kind.as_label(),
                self.label,
                self.id,
                key_level.display_label(),
                self.wrap_public_key.alg_id,
                target.display_label(),
                target.wrap_algorithm().as_u8(),
            ));
        }
        None
    }
}

/// Structured description of a device, agent seat, or member blocking a security-level change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompatibleParticipant {
    pub id: String,
    pub label: String,
    pub kind: ParticipantKind,
    pub current_level: SecurityLevel,
    pub reason: String,
}

/// Level-tagged, signed `VaultItemKey` handoff envelope produced for an enrolled participant
/// (device, agent seat, or shared-vault member) at either `Standard` (`0x01`/`0x01`) or
/// `CNSA 2.0` (`0x02`/`0x12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyHandoffEnvelope {
    /// Recipient KEM wrapping algorithm id (`0x01` = X-Wing, `0x02` = ML-KEM-1024).
    pub alg_id: u8,
    /// Attestation signature algorithm id (`0x01` = ML-DSA-65+Ed25519, `0x12` = ML-DSA-87).
    pub signature_alg_id: u8,
    /// Security level governing this handoff.
    pub security_level: SecurityLevel,
    /// Target vault identifier.
    pub vault_id: VaultId,
    /// New vault `key_version` carried inside `wrapped_key`.
    pub key_version: u32,
    /// Recipient participant identifier.
    pub recipient_id: String,
    /// HPKE-wrapped 32-byte [`VaultItemKey`].
    pub wrapped_key: RecipientWrappedKey,
    /// Issuer's public verifying key matching `signature_alg_id`.
    pub issuer_verifying_key: VaultVerifyingKey,
    /// Cryptographic attestation over all envelope metadata and ciphertext.
    pub attestation: VaultSignature,
}

/// Summary returned after successfully changing a vault's [`SecurityLevel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityLevelChangeReport {
    pub vault_id: VaultId,
    pub previous_level: SecurityLevel,
    pub new_level: SecurityLevel,
    pub previous_key_version: u32,
    pub new_key_version: u32,
    pub items_rewrapped: usize,
    pub wrap_alg_id: u8,
    pub signature_alg_id: u8,
    pub handoff_envelopes: Vec<VaultKeyHandoffEnvelope>,
}

/// Metadata-only, cryptographically signed vault export manifest proving active vault security
/// level and carrying the signing `alg_id` (`0x01` for Standard, `0x12` for CNSA 2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedVaultExport {
    pub format_version: u32,
    pub vault_id: VaultId,
    pub vault_name: String,
    pub security_level: SecurityLevel,
    pub key_version: u32,
    pub exported_at_ms: u64,
    pub item_count: usize,
    /// Domain-separated BLAKE3 digest (hex) over vault metadata and item version inventory.
    pub manifest_digest_hex: String,
    /// Signing key's public key (`alg_id` `0x01` or `0x12`).
    pub verifying_key: VaultVerifyingKey,
    /// Signature over the canonical export transcript (`alg_id` `0x01` or `0x12`).
    pub signature: VaultSignature,
}

/// Compute the effective [`SecurityLevel`] of a shared vault from its members' configured levels.
///
/// Always selects the stricter level (`Cnsa2` beats `Standard`). An empty member slice defaults
/// to [`SecurityLevel::Cnsa2`].
#[must_use]
pub fn effective_shared_vault_security_level(member_levels: &[SecurityLevel]) -> SecurityLevel {
    if member_levels.is_empty() {
        return SecurityLevel::default();
    }
    member_levels
        .iter()
        .copied()
        .fold(SecurityLevel::Standard, SecurityLevel::strictest)
}

fn build_handoff_wrap_aad(
    alg_id: u8,
    security_level: SecurityLevel,
    vault_id: VaultId,
    key_version: u32,
    recipient_id: &str,
) -> Result<Vec<u8>, StoreError> {
    let recipient_bytes = recipient_id.as_bytes();
    let recipient_len = u32::try_from(recipient_bytes.len())
        .map_err(|_| StoreError::Validation("recipient_id exceeds u32 length".to_owned()))?;
    let level_bytes = security_level.as_str().as_bytes();
    let mut aad = Vec::with_capacity(
        LEVEL_HANDOFF_SIG_CONTEXT.len()
            + 1
            + 1
            + level_bytes.len()
            + 16
            + 4
            + 4
            + recipient_bytes.len(),
    );
    aad.extend_from_slice(LEVEL_HANDOFF_SIG_CONTEXT.as_bytes());
    aad.push(alg_id);
    aad.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    aad.extend_from_slice(level_bytes);
    aad.extend_from_slice(vault_id.as_uuid().as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&recipient_len.to_be_bytes());
    aad.extend_from_slice(recipient_bytes);
    Ok(aad)
}

#[allow(clippy::too_many_arguments)]
fn build_handoff_attestation_transcript(
    alg_id: u8,
    signature_alg_id: u8,
    security_level: SecurityLevel,
    vault_id: VaultId,
    key_version: u32,
    recipient_id: &str,
    wrapped_key: &RecipientWrappedKey,
    issuer_verifying_key: &VaultVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    let recipient_bytes = recipient_id.as_bytes();
    let recipient_len = u32::try_from(recipient_bytes.len())
        .map_err(|_| StoreError::Validation("recipient_id exceeds u32 length".to_owned()))?;
    let enc_len = u32::try_from(wrapped_key.encapped_key.len())
        .map_err(|_| StoreError::Validation("encapped_key exceeds u32 length".to_owned()))?;
    let ct_len = u32::try_from(wrapped_key.ciphertext.len())
        .map_err(|_| StoreError::Validation("ciphertext exceeds u32 length".to_owned()))?;
    let vk_bytes = issuer_verifying_key.to_bytes();
    let vk_len = u32::try_from(vk_bytes.len())
        .map_err(|_| StoreError::Validation("verifying_key exceeds u32 length".to_owned()))?;
    let level_bytes = security_level.as_str().as_bytes();

    let mut out = Vec::with_capacity(
        2 + 1
            + level_bytes.len()
            + 16
            + 4
            + 4
            + recipient_bytes.len()
            + 1
            + 4
            + wrapped_key.encapped_key.len()
            + 4
            + wrapped_key.ciphertext.len()
            + 4
            + vk_bytes.len(),
    );
    out.push(alg_id);
    out.push(signature_alg_id);
    out.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(level_bytes);
    out.extend_from_slice(vault_id.as_uuid().as_bytes());
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(&recipient_len.to_be_bytes());
    out.extend_from_slice(recipient_bytes);
    out.push(wrapped_key.alg_id);
    out.extend_from_slice(&enc_len.to_be_bytes());
    out.extend_from_slice(&wrapped_key.encapped_key);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&wrapped_key.ciphertext);
    out.extend_from_slice(&vk_len.to_be_bytes());
    out.extend_from_slice(&vk_bytes);
    Ok(out)
}

/// Seal a [`VaultItemKey`] for `recipient_pk` at `security_level` and sign the handoff with
/// `issuer_signing_key`.
///
/// Enforces that `issuer_signing_key` matches `security_level` and that `recipient_pk` satisfies
/// `security_level` (rejecting Standard `0x01` recipients when sealing a CNSA 2.0 `0x02` vault).
pub fn seal_level_handoff_envelope(
    security_level: SecurityLevel,
    vault_id: VaultId,
    key_version: u32,
    recipient_id: &str,
    recipient_pk: &RecipientPublicKey,
    vault_item_key: &VaultItemKey,
    issuer_signing_key: &VaultSigningKey,
) -> Result<VaultKeyHandoffEnvelope, StoreError> {
    let trimmed_id = recipient_id.trim();
    if trimmed_id.is_empty() {
        return Err(StoreError::Validation(
            "recipient_id must not be empty".to_owned(),
        ));
    }

    let expected_sig_alg = security_level.signature_algorithm();
    if issuer_signing_key.alg_id() != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            issuer_signing_key.alg_id(),
        )));
    }

    recipient_pk.validate()?;
    let pk_level = recipient_pk.security_level()?;
    if !pk_level.meets(security_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            recipient_pk.alg_id,
        )));
    }

    let wrap_alg_id = recipient_pk.alg_id;
    let wrap_aad = build_handoff_wrap_aad(
        wrap_alg_id,
        security_level,
        vault_id,
        key_version,
        trimmed_id,
    )?;
    let wrapped_key = wrap_for_recipient(recipient_pk, vault_item_key.as_bytes(), &wrap_aad)?;

    let issuer_verifying_key = issuer_signing_key.verifying_key();
    let transcript = build_handoff_attestation_transcript(
        wrap_alg_id,
        expected_sig_alg.as_u8(),
        security_level,
        vault_id,
        key_version,
        trimmed_id,
        &wrapped_key,
        &issuer_verifying_key,
    )?;
    let attestation = sign_vault(
        issuer_signing_key,
        LEVEL_HANDOFF_SIG_CONTEXT.as_bytes(),
        &transcript,
    )?;

    Ok(VaultKeyHandoffEnvelope {
        alg_id: wrap_alg_id,
        signature_alg_id: expected_sig_alg.as_u8(),
        security_level,
        vault_id,
        key_version,
        recipient_id: trimmed_id.to_owned(),
        wrapped_key,
        issuer_verifying_key,
        attestation,
    })
}

/// Verify the attestation signature against the pinned `expected_issuer_vk` and minimum
/// `expected_min_level`, then unwrap a [`VaultKeyHandoffEnvelope`] using `recipient_sk`.
///
/// Fails closed on issuer key mismatch, security-level downgrade below `expected_min_level`,
/// algorithm mismatch, tampered metadata/ciphertext, or wrong recipient key.
pub fn open_level_handoff_envelope(
    envelope: &VaultKeyHandoffEnvelope,
    recipient_sk: &RecipientSecretKey,
    expected_issuer_vk: &VaultVerifyingKey,
    expected_min_level: SecurityLevel,
) -> Result<VaultItemKey, StoreError> {
    if !envelope.security_level.meets(expected_min_level) {
        return Err(StoreError::Validation(format!(
            "handoff envelope security level {} does not meet required minimum {}",
            envelope.security_level.display_label(),
            expected_min_level.display_label()
        )));
    }

    expected_issuer_vk.validate()?;
    let expected_sig_alg = envelope.security_level.signature_algorithm();
    if expected_issuer_vk.alg_id != expected_sig_alg.as_u8()
        || envelope.signature_alg_id != expected_sig_alg.as_u8()
        || envelope.issuer_verifying_key.alg_id != expected_sig_alg.as_u8()
        || envelope.attestation.alg_id != expected_sig_alg.as_u8()
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.signature_alg_id,
        )));
    }

    if !envelope.issuer_verifying_key.ct_eq(expected_issuer_vk) {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }

    let wrap_alg = arxiph_crypto::RecipientWrapAlgorithm::from_u8(envelope.alg_id)?;
    if !wrap_alg.security_level().meets(envelope.security_level)
        || !wrap_alg.security_level().meets(expected_min_level)
        || envelope.wrapped_key.alg_id != envelope.alg_id
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }

    let transcript = build_handoff_attestation_transcript(
        envelope.alg_id,
        envelope.signature_alg_id,
        envelope.security_level,
        envelope.vault_id,
        envelope.key_version,
        &envelope.recipient_id,
        &envelope.wrapped_key,
        &envelope.issuer_verifying_key,
    )?;
    verify_vault(
        expected_issuer_vk,
        LEVEL_HANDOFF_SIG_CONTEXT.as_bytes(),
        &transcript,
        &envelope.attestation,
    )?;

    let wrap_aad = build_handoff_wrap_aad(
        envelope.alg_id,
        envelope.security_level,
        envelope.vault_id,
        envelope.key_version,
        &envelope.recipient_id,
    )?;
    let plaintext = unwrap_from_recipient(recipient_sk, &envelope.wrapped_key, &wrap_aad)?;
    Ok(VaultItemKey::try_from_slice(plaintext.expose_secret())?)
}

fn build_export_transcript(export: &SignedVaultExport) -> Result<Vec<u8>, StoreError> {
    let name_bytes = export.vault_name.as_bytes();
    let name_len = u32::try_from(name_bytes.len())
        .map_err(|_| StoreError::Validation("vault_name exceeds u32 length".to_owned()))?;
    let level_bytes = export.security_level.as_str().as_bytes();
    let digest_bytes = export.manifest_digest_hex.as_bytes();
    let item_count_u64 = u64::try_from(export.item_count)
        .map_err(|_| StoreError::Validation("item_count exceeds u64".to_owned()))?;
    let vk_bytes = export.verifying_key.to_bytes();
    let vk_len = u32::try_from(vk_bytes.len())
        .map_err(|_| StoreError::Validation("verifying_key exceeds u32 length".to_owned()))?;

    let mut out = Vec::with_capacity(
        4 + 16
            + 4
            + name_bytes.len()
            + 1
            + level_bytes.len()
            + 4
            + 8
            + 8
            + 4
            + digest_bytes.len()
            + 4
            + vk_bytes.len(),
    );
    out.extend_from_slice(&export.format_version.to_be_bytes());
    out.extend_from_slice(export.vault_id.as_uuid().as_bytes());
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(name_bytes);
    out.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(level_bytes);
    out.extend_from_slice(&export.key_version.to_be_bytes());
    out.extend_from_slice(&export.exported_at_ms.to_be_bytes());
    out.extend_from_slice(&item_count_u64.to_be_bytes());
    out.extend_from_slice(&(u32::try_from(digest_bytes.len()).unwrap_or(u32::MAX)).to_be_bytes());
    out.extend_from_slice(digest_bytes);
    out.extend_from_slice(&vk_len.to_be_bytes());
    out.extend_from_slice(&vk_bytes);
    Ok(out)
}

/// Verify a [`SignedVaultExport`] manifest against the pinned `expected_vk` and minimum
/// `expected_min_level`, confirming its signing `alg_id` matches `export.security_level`
/// (`0x12` for CNSA 2.0, `0x01` for Standard).
///
/// Fails closed on signer mismatch, security-level downgrade below `expected_min_level`,
/// unsupported format version, algorithm mismatch, or signature tampering.
pub fn verify_signed_export(
    export: &SignedVaultExport,
    expected_vk: &VaultVerifyingKey,
    expected_min_level: SecurityLevel,
) -> Result<(), StoreError> {
    if export.format_version != SIGNED_VAULT_EXPORT_FORMAT_V1 {
        return Err(StoreError::Validation(format!(
            "unsupported signed export format version {}",
            export.format_version
        )));
    }
    if !export.security_level.meets(expected_min_level) {
        return Err(StoreError::Validation(format!(
            "signed export security level {} does not meet required minimum {}",
            export.security_level.display_label(),
            expected_min_level.display_label()
        )));
    }
    expected_vk.validate()?;
    let expected_sig_alg = export.security_level.signature_algorithm().as_u8();
    if expected_vk.alg_id != expected_sig_alg
        || export.verifying_key.alg_id != expected_sig_alg
        || export.signature.alg_id != expected_sig_alg
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            export.signature.alg_id,
        )));
    }
    if !export.verifying_key.ct_eq(expected_vk) {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }
    let transcript = build_export_transcript(export)?;
    verify_vault(
        expected_vk,
        VAULT_EXPORT_SIG_CONTEXT.as_bytes(),
        &transcript,
        &export.signature,
    )?;
    Ok(())
}

impl ArxiphVault {
    /// Inspect `participants` and return every device, agent seat, or member that cannot satisfy
    /// `target_level` (empty slice means the level change may proceed).
    #[must_use]
    pub fn check_participants_for_security_level(
        target_level: SecurityLevel,
        participants: &[EnrolledParticipant],
    ) -> Vec<IncompatibleParticipant> {
        participants
            .iter()
            .filter_map(|p| {
                let reason = p.incompatibility_reason(target_level)?;
                Some(IncompatibleParticipant {
                    id: p.id.clone(),
                    label: p.label.clone(),
                    kind: p.kind,
                    current_level: p
                        .wrap_public_key
                        .security_level()
                        .unwrap_or(SecurityLevel::Standard),
                    reason,
                })
            })
            .collect()
    }

    /// Change this vault's [`SecurityLevel`], re-wrapping every item key under a rotated
    /// `VaultItemKey` (`key_version + 1`), sealing attested handoff envelopes for every enrolled
    /// participant at the new level, and recording a metadata-only activity event.
    ///
    /// Refuses the change without mutating the vault if any enrolled device, agent seat, or
    /// member in `participants` cannot meet `target_level`, returning
    /// [`StoreError::IncompatibleParticipants`] listing every blocking participant.
    pub fn set_security_level(
        &self,
        target_level: SecurityLevel,
        participants: &[EnrolledParticipant],
        issuer_signing_key: &VaultSigningKey,
        now_ms: u64,
    ) -> Result<SecurityLevelChangeReport, StoreError> {
        self.ensure_unlocked()?;
        let now_i64 = u64_to_i64(now_ms, "vault_meta.updated_at_ms")?;

        // 0. Enforce one-way CNSA 2.0 upgrade monotonicity (matches vault_meta CRDT RankTable).
        let previous_level = self.security_level()?;
        if previous_level == SecurityLevel::Cnsa2 && target_level == SecurityLevel::Standard {
            return Err(StoreError::Validation(
                "cannot downgrade a CNSA 2.0 vault to Standard".to_owned(),
            ));
        }

        // 1. Refuse immediately if the issuer signing key does not match the target level.
        let expected_sig_alg = target_level.signature_algorithm();
        if issuer_signing_key.alg_id() != expected_sig_alg.as_u8() {
            return Err(StoreError::Validation(format!(
                "issuer signing key alg 0x{:02x} does not match target security level {} (expected 0x{:02x})",
                issuer_signing_key.alg_id(),
                target_level.display_label(),
                expected_sig_alg.as_u8()
            )));
        }

        // 2. Check every enrolled device, agent seat, and member before touching any state.
        let incompatible = Self::check_participants_for_security_level(target_level, participants);
        if !incompatible.is_empty() {
            return Err(StoreError::IncompatibleParticipants {
                target_level,
                participants: incompatible.into_iter().map(|p| p.reason).collect(),
            });
        }

        // 3. Load current vault metadata + VaultItemKey and allocate rotated VaultItemKey.
        let (vault_id, old_vik, old_key_ver) = self.ensure_vault_meta(now_ms)?;
        let new_key_ver = old_key_ver
            .checked_add(1)
            .ok_or_else(|| StoreError::Validation("vault key_version overflow".to_owned()))?;

        let fresh_vault_key = VaultKey::try_generate()?;
        let new_vik = derive_vault_item_key(&fresh_vault_key, vault_id.as_uuid());
        drop(fresh_vault_key);

        // 4. Pre-compute re-wrapped ItemKey & attachment file-key blobs before any SQLite write.
        let pb = self.privatebase();
        let item_rows = pb
            .query("SELECT id FROM vault_items ORDER BY id ASC", ())
            .map_err(StoreError::from_privatebase)?;

        struct RewrappedEntry {
            id_str: String,
            new_wrapped_blob: Vec<u8>,
        }

        let mut rewrapped_items = Vec::with_capacity(item_rows.rows.len());
        for row in &item_rows.rows {
            let id_str = row
                .as_str(0)
                .ok_or_else(|| StoreError::Schema("vault_items.id is not TEXT".to_owned()))?
                .to_owned();
            let item_id = ItemId::parse_str(&id_str).map_err(|e| {
                StoreError::Schema(format!("invalid vault_items.id '{id_str}': {e}"))
            })?;

            let item_key = self.unwrap_stored_item_key(vault_id, &old_vik, item_id)?;
            let new_wrapped = wrap_item_key_with(
                &new_vik,
                vault_id.as_uuid(),
                item_id.as_uuid(),
                new_key_ver,
                &item_key,
            )?;
            drop(item_key);

            rewrapped_items.push(RewrappedEntry {
                id_str,
                new_wrapped_blob: crate::vault::encode_wrapped_item_key(&new_wrapped),
            });
        }

        let att_rows = pb
            .query("SELECT id FROM item_attachments ORDER BY id ASC", ())
            .map_err(StoreError::from_privatebase)?;
        let mut rewrapped_attachments = Vec::with_capacity(att_rows.rows.len());
        for row in &att_rows.rows {
            let att_id_str = row
                .as_str(0)
                .ok_or_else(|| StoreError::Schema("item_attachments.id is not TEXT".to_owned()))?
                .to_owned();
            let att_id = AttachmentId::parse_str(&att_id_str).map_err(|e| {
                StoreError::Schema(format!("invalid item_attachments.id '{att_id_str}': {e}"))
            })?;

            let file_key = self.unwrap_stored_attachment_key(vault_id, &old_vik, att_id)?;
            let new_wrapped = wrap_item_key_with(
                &new_vik,
                vault_id.as_uuid(),
                att_id.as_uuid(),
                new_key_ver,
                &file_key,
            )?;
            drop(file_key);

            rewrapped_attachments.push(RewrappedEntry {
                id_str: att_id_str,
                new_wrapped_blob: crate::vault::encode_wrapped_item_key(&new_wrapped),
            });
        }

        // 5. Seal signed handoff envelopes for every enrolled participant before mutating DB.
        let mut handoff_envelopes = Vec::with_capacity(participants.len());
        for participant in participants {
            let envelope = seal_level_handoff_envelope(
                target_level,
                vault_id,
                new_key_ver,
                &participant.id,
                &participant.wrap_public_key,
                &new_vik,
                issuer_signing_key,
            )?;
            handoff_envelopes.push(envelope);
        }

        // 6. Apply all item re-wraps, attachment key re-wraps, vault_meta update, and persisted
        //    handoff envelopes inside ONE atomic SQLite transaction (all-or-nothing).
        let new_key_ver_i64 = i64::from(new_key_ver);
        let vault_id_str = vault_id.to_string();
        let new_vik_bytes = Zeroizing::new(new_vik.as_bytes().to_vec());
        pb.transaction(|tx| {
            for entry in &rewrapped_items {
                let affected = tx.execute(
                    "UPDATE vault_items \
                     SET key_version = ?1, updated_at_ms = ?2, wrapped_item_key = ?3 \
                     WHERE id = ?4",
                    params![
                        new_key_ver_i64,
                        now_i64,
                        entry.new_wrapped_blob.as_slice(),
                        entry.id_str.as_str(),
                    ],
                )?;
                if affected != 1 {
                    return Err(SyncEngineError::InvalidArgument(format!(
                        "expected 1 vault_items row for '{}' during security level change, updated {affected}",
                        entry.id_str
                    )));
                }
            }
            for entry in &rewrapped_attachments {
                let affected = tx.execute(
                    "UPDATE item_attachments SET wrapped_file_key = ?1 WHERE id = ?2",
                    params![entry.new_wrapped_blob.as_slice(), entry.id_str.as_str()],
                )?;
                if affected != 1 {
                    return Err(SyncEngineError::InvalidArgument(format!(
                        "expected 1 item_attachments row for '{}' during security level change, updated {affected}",
                        entry.id_str
                    )));
                }
            }
            let meta_affected = tx.execute(
                "UPDATE vault_meta \
                 SET security_level = ?1, key_version = ?2, updated_at_ms = ?3, vault_item_key = ?4 \
                 WHERE singleton = ?5 AND vault_id = ?6",
                params![
                    target_level.as_str(),
                    new_key_ver_i64,
                    now_i64,
                    new_vik_bytes.as_slice(),
                    crate::schema::VAULT_META_SINGLETON_KEY,
                    vault_id_str.as_str(),
                ],
            )?;
            if meta_affected != 1 {
                return Err(SyncEngineError::InvalidArgument(format!(
                    "expected 1 vault_meta row for '{vault_id_str}' during security level change, updated {meta_affected}"
                )));
            }
            crate::key_handoffs::persist_level_handoffs_in_tx(tx, &handoff_envelopes, now_i64)?;
            Ok(())
        })
        .map_err(StoreError::from_privatebase)?;

        drop(new_vik_bytes);
        drop(old_vik);
        drop(new_vik);

        // 7. Record strictly metadata-only activity event (zero secrets).
        let detail_json = serde_json::json!({
            "previous_level": previous_level.as_str(),
            "new_level": target_level.as_str(),
            "new_key_version": new_key_ver,
            "items_rewrapped": rewrapped_items.len(),
            "participants_rekeyed": handoff_envelopes.len(),
            "wrap_alg_id": target_level.wrap_algorithm().as_u8(),
            "signature_alg_id": target_level.signature_algorithm().as_u8(),
        })
        .to_string();
        let event_id = new_uuid_v7(now_ms)?;
        activity::record_activity(
            self,
            &ActivityEvent {
                id: event_id,
                item_id: None,
                action: ActivityAction::SecurityLevelChanged,
                actor_device_id: String::new(),
                detail_json,
                occurred_at_ms: now_ms,
            },
        )?;

        self.mark_search_dirty();
        self.emit_items_changed();

        Ok(SecurityLevelChangeReport {
            vault_id,
            previous_level,
            new_level: target_level,
            previous_key_version: old_key_ver,
            new_key_version: new_key_ver,
            items_rewrapped: rewrapped_items.len(),
            wrap_alg_id: target_level.wrap_algorithm().as_u8(),
            signature_alg_id: target_level.signature_algorithm().as_u8(),
            handoff_envelopes,
        })
    }

    /// Produce a signed, metadata-only [`SignedVaultExport`] manifest authenticated under the
    /// vault's active [`SecurityLevel`] (`alg_id = 0x12` for CNSA 2.0, `0x01` for Standard).
    pub fn export_signed_manifest(
        &self,
        signing_key: &VaultSigningKey,
        now_ms: u64,
    ) -> Result<SignedVaultExport, StoreError> {
        self.ensure_unlocked()?;
        let (vault_id, _vik, key_version) = self.ensure_vault_meta(now_ms)?;
        let security_level = self.security_level()?;
        let expected_sig_alg = security_level.signature_algorithm();
        if signing_key.alg_id() != expected_sig_alg.as_u8() {
            return Err(StoreError::Validation(format!(
                "export signing key alg 0x{:02x} does not match vault security level {} (expected 0x{:02x})",
                signing_key.alg_id(),
                security_level.display_label(),
                expected_sig_alg.as_u8()
            )));
        }

        let pb = self.privatebase();
        let vault_name = self.vault_name()?.unwrap_or_else(|| "Vault".to_owned());

        let item_rows = pb
            .query(
                "SELECT id, item_type, key_version, rev, updated_at_ms \
                 FROM vault_items WHERE trashed_at_ms = 0 ORDER BY id ASC",
                (),
            )
            .map_err(StoreError::from_privatebase)?;

        let mut manifest_bytes = Vec::with_capacity(64 + item_rows.rows.len() * 64);
        manifest_bytes.extend_from_slice(vault_id.as_uuid().as_bytes());
        manifest_bytes.extend_from_slice(security_level.as_str().as_bytes());
        manifest_bytes.extend_from_slice(&key_version.to_be_bytes());
        for row in &item_rows.rows {
            let id = row.as_str(0).unwrap_or("");
            let item_type = row.as_i64(1).unwrap_or(0);
            let kv = row.as_i64(2).unwrap_or(0);
            let rev = row.as_i64(3).unwrap_or(0);
            let updated = row.as_i64(4).unwrap_or(0);
            manifest_bytes
                .extend_from_slice(&u32::try_from(id.len()).unwrap_or(u32::MAX).to_be_bytes());
            manifest_bytes.extend_from_slice(id.as_bytes());
            manifest_bytes.extend_from_slice(&item_type.to_be_bytes());
            manifest_bytes.extend_from_slice(&kv.to_be_bytes());
            manifest_bytes.extend_from_slice(&rev.to_be_bytes());
            manifest_bytes.extend_from_slice(&updated.to_be_bytes());
        }
        let digest = arxiph_crypto::keyed_domain_digest(
            "Arxiph 2026 signed vault export v1",
            &manifest_bytes,
        );
        let manifest_digest_hex = hex::encode(digest);

        let verifying_key = signing_key.verifying_key();
        let mut export = SignedVaultExport {
            format_version: SIGNED_VAULT_EXPORT_FORMAT_V1,
            vault_id,
            vault_name,
            security_level,
            key_version,
            exported_at_ms: now_ms,
            item_count: item_rows.rows.len(),
            manifest_digest_hex,
            verifying_key,
            signature: VaultSignature {
                alg_id: expected_sig_alg.as_u8(),
                signature: Vec::new(),
            },
        };

        let transcript = build_export_transcript(&export)?;
        export.signature = sign_vault(
            signing_key,
            VAULT_EXPORT_SIG_CONTEXT.as_bytes(),
            &transcript,
        )?;
        Ok(export)
    }
}
