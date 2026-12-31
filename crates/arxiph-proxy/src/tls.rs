// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strict hybrid / post-quantum-only TLS 1.3 transport configuration for `arxiph-proxy`.
//!
//! Never permits silent fallback to classical-only key exchange groups (`X25519`, `secp256r1`,
//! `secp384r1`) or TLS 1.2:
//! - [`SecurityLevel::Standard`]: TLS 1.3 only, key-exchange groups restricted strictly to
//!   `SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`
//!   (preferring ML-KEM-1024 first, then X25519MLKEM768) with `TLS_AES_256_GCM_SHA384` and
//!   `TLS_CHACHA20_POLY1305_SHA256`. Classical-only peers are refused during handshake.
//! - [`SecurityLevel::Cnsa2`]: TLS 1.3 only, key-exchange groups restricted strictly to
//!   `SECP384R1MLKEM1024` and `MLKEM1024`, cipher suite restricted strictly to
//!   `TLS_AES_256_GCM_SHA384`.

use std::sync::Arc;

use arxiph_crypto::SecurityLevel;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};

/// Build a `rustls` [`CryptoProvider`] containing **only** post-quantum / hybrid key-exchange
/// groups and TLS 1.3 cipher suites matching `level` (zero classical-only KX fallback).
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

/// Build a strict TLS 1.3 post-quantum-only [`ClientConfig`] refusing classical-only servers.
pub fn pq_client_config(
    level: SecurityLevel,
    roots: RootCertStore,
    client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, String> {
    let provider = pq_crypto_provider(level);
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("PQ TLS 1.3 client config error: {e}"))?
        .with_root_certificates(roots);
    match client_identity {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("mTLS client cert config error: {e}")),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Build a strict TLS 1.3 post-quantum-only [`ServerConfig`] refusing classical-only clients.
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
