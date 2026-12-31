// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum TLS 1.3 transport configuration for `arxiph-proxy`.
//!
//! Policy split between local loopback server links and third-party upstream servers:
//! - **Local loopback server (`pq_server_config`, `LocalCa`):** Always post-quantum / hybrid-only
//!   TLS 1.3 between Arxiph and local agents (refuses classical-only clients).
//! - **Upstream client (`upstream_client_config`):**
//!   - [`UpstreamTlsPolicy::StandardPreferPq`] (`SecurityLevel::Standard`, `require_pq = false`):
//!     Offers hybrid/PQ ML-KEM groups **first** (`SECP384R1MLKEM1024`, `X25519MLKEM768`,
//!     `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`) and allows classical TLS 1.3 fallback
//!     (`X25519`, `secp256r1`, `secp384r1`) so third-party APIs that have not yet deployed ML-KEM
//!     keep working. Every connection records its negotiated key-exchange group and flags classical
//!     fallback in the proxy audit log and Security view (`Quantum exposure`).
//!   - [`UpstreamTlsPolicy::StrictHybridPq`] (`SecurityLevel::Standard`, per-endpoint `require_pq = true`):
//!     Refuses classical-only upstream servers (ML-KEM hybrid/pure groups only).
//!   - [`UpstreamTlsPolicy::Cnsa2Strict`] (`SecurityLevel::Cnsa2`):
//!     Strictly enforces `SECP384R1MLKEM1024` / `MLKEM1024` + `TLS_AES_256_GCM_SHA384` and refuses
//!     classical-only or ML-KEM-768-only upstream servers with a clear error naming the host and
//!     how to allow it.

use std::fmt;
use std::sync::Arc;

use arxiph_crypto::SecurityLevel;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};

/// Effective TLS 1.3 key-exchange policy for an upstream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamTlsPolicy {
    /// Offer PQ/hybrid ML-KEM groups first, allowing classical TLS 1.3 (`X25519`, `P-256`,
    /// `P-384`) fallback for third-party servers that do not yet support ML-KEM (flagged as a
    /// warning in proxy audit and Quantum exposure).
    StandardPreferPq,
    /// Require hybrid/pure ML-KEM (per-endpoint `require_pq = true` under Standard mode); refuse
    /// classical-only upstream peers.
    StrictHybridPq,
    /// Require CNSA 2.0 (`SECP384R1MLKEM1024` or `MLKEM1024` + `TLS_AES_256_GCM_SHA384`); refuse
    /// classical-only and ML-KEM-768-only upstream peers.
    Cnsa2Strict,
}

impl UpstreamTlsPolicy {
    /// Resolve the upstream TLS policy from the vault's [`SecurityLevel`] and an optional
    /// per-endpoint `require_pq` override.
    #[must_use]
    pub const fn from_level(level: SecurityLevel, require_pq: bool) -> Self {
        match level {
            SecurityLevel::Cnsa2 => Self::Cnsa2Strict,
            SecurityLevel::Standard if require_pq => Self::StrictHybridPq,
            SecurityLevel::Standard => Self::StandardPreferPq,
        }
    }

    /// Return `true` when classical-only upstream servers are refused.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::StrictHybridPq | Self::Cnsa2Strict)
    }
}

/// Build a `rustls` [`CryptoProvider`] containing **only** post-quantum / hybrid key-exchange
/// groups and TLS 1.3 cipher suites matching `level` (zero classical-only KX fallback).
///
/// Used for the local loopback CA/server side between Arxiph and local agents and for strict
/// post-quantum clients.
#[must_use]
pub fn pq_crypto_provider(level: SecurityLevel) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    match level {
        SecurityLevel::Standard => {
            provider.kx_groups = vec![
                kx_group::SECP384R1MLKEM1024,
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::MLKEM1024,
                kx_group::MLKEM768,
            ];
            provider.cipher_suites = vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ];
        }
        SecurityLevel::Cnsa2 => {
            provider.kx_groups = vec![kx_group::SECP384R1MLKEM1024, kx_group::MLKEM1024];
            provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
        }
    }
    Arc::new(provider)
}

/// Build a `rustls` [`CryptoProvider`] for an upstream client matching [`UpstreamTlsPolicy`].
#[must_use]
pub fn upstream_crypto_provider(policy: UpstreamTlsPolicy) -> Arc<CryptoProvider> {
    match policy {
        UpstreamTlsPolicy::StandardPreferPq => {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                // Prefer hybrid / pure post-quantum ML-KEM groups first.
                kx_group::SECP384R1MLKEM1024,
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::MLKEM1024,
                kx_group::MLKEM768,
                // Classical TLS 1.3 fallback allowed under Standard mode (logged & surfaced in UI).
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ];
            provider.cipher_suites = vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                cipher_suite::TLS13_AES_128_GCM_SHA256,
            ];
            Arc::new(provider)
        }
        UpstreamTlsPolicy::StrictHybridPq => pq_crypto_provider(SecurityLevel::Standard),
        UpstreamTlsPolicy::Cnsa2Strict => pq_crypto_provider(SecurityLevel::Cnsa2),
    }
}

/// Build an upstream TLS 1.3 [`ClientConfig`] honoring [`UpstreamTlsPolicy`].
pub fn upstream_client_config(
    policy: UpstreamTlsPolicy,
    roots: RootCertStore,
    client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, String> {
    let provider = upstream_crypto_provider(policy);
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 client config error: {e}"))?
        .with_root_certificates(roots);
    match client_identity {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("mTLS client cert config error: {e}")),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Build a strict TLS 1.3 post-quantum-only [`ClientConfig`] refusing classical-only servers
/// (used for local loopback CA clients and strict PQ verification).
pub fn pq_client_config(
    level: SecurityLevel,
    roots: RootCertStore,
    client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, String> {
    upstream_client_config(
        UpstreamTlsPolicy::from_level(level, true),
        roots,
        client_identity,
    )
}

/// Build a strict TLS 1.3 post-quantum-only [`ServerConfig`] refusing classical-only clients
/// (local loopback server side between Arxiph and local agents).
pub fn pq_server_config(
    level: SecurityLevel,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, String> {
    let provider = pq_crypto_provider(level);
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("PQ TLS 1.3 server config error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("PQ TLS 1.3 server cert error: {e}"))
}

/// Format an actionable upstream TLS handshake error naming `host` and how to allow classical
/// fallback when refused by CNSA 2.0 or per-endpoint `require_pq`.
#[must_use]
pub fn format_upstream_tls_error(
    host: &str,
    policy: UpstreamTlsPolicy,
    err: impl fmt::Display,
) -> String {
    match policy {
        UpstreamTlsPolicy::Cnsa2Strict => format!(
            "Upstream TLS to '{host}' was refused under CNSA 2.0 strict post-quantum mode (server may not offer ML-KEM-1024 key exchange): {err}. To allow classical TLS fallback for '{host}', switch the vault Security level to Standard (and ensure per-endpoint require_pq is off)."
        ),
        UpstreamTlsPolicy::StrictHybridPq => format!(
            "Upstream TLS to '{host}' was refused because per-endpoint require_pq is enabled (server may not offer ML-KEM key exchange): {err}. To allow classical TLS fallback for '{host}', disable require_pq for '{host}'."
        ),
        UpstreamTlsPolicy::StandardPreferPq => {
            format!("Upstream TLS connect to '{host}' failed: {err}")
        }
    }
}

/// Human-readable name for a negotiated `rustls` [`NamedGroup`].
#[must_use]
pub fn named_group_label(group: NamedGroup) -> String {
    format!("{group:?}")
}

/// Return `true` when `group` is a post-quantum or hybrid ML-KEM TLS 1.3 key-exchange group.
#[must_use]
pub const fn is_pq_kx_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::secp384r1MLKEM1024
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// Return `true` when `group` satisfies CNSA 2.0 (`ML-KEM-1024` or `secp384r1MLKEM1024`).
#[must_use]
pub const fn is_cnsa2_kx_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::secp384r1MLKEM1024 | NamedGroup::MLKEM1024
    )
}
