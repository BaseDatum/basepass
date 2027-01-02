// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Protocol endpoint configuration, persistence store, and TLS overrides.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use crate::atomic_file::{
    check_regular_or_missing, read_regular_file_to_string, write_private_file_atomic,
};

/// Supported non-HTTP protocol endpoint adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointProtocol {
    Redis,
    Postgres,
    Mtls,
}

impl EndpointProtocol {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Redis => "Redis",
            Self::Postgres => "Postgres",
            Self::Mtls => "mTLS",
        }
    }

    #[must_use]
    pub const fn default_local_port(self) -> u16 {
        match self {
            Self::Redis => 16379,
            Self::Postgres => 15432,
            Self::Mtls => 18443,
        }
    }
}

/// Persisted configuration for one fixed-port local protocol endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolEndpointConfig {
    pub id: String,
    pub name: String,
    pub protocol: EndpointProtocol,
    pub local_host: String,
    pub local_port: u16,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub upstream_tls: bool,
    /// `cx://<vault>/<item>/<field>` reference for password or mTLS client cert/key bundle.
    pub secret_ref: String,
    pub username: Option<String>,
    pub database: Option<String>,
    pub seat_id: String,
    pub enabled: bool,
    /// Per-endpoint toggle requiring post-quantum ML-KEM key exchange even when the vault is in
    /// `Standard` mode (refuses classical-only upstream TLS peers when `true`).
    #[serde(default)]
    pub require_pq: bool,
}

impl ProtocolEndpointConfig {
    /// Human-readable local connection hint (never contains secrets).
    #[must_use]
    pub fn local_connection_uri(&self) -> String {
        match self.protocol {
            EndpointProtocol::Redis => format!("redis://{}:{}", self.local_host, self.local_port),
            EndpointProtocol::Postgres => {
                let db = self.database.as_deref().unwrap_or("app");
                format!("postgres://{}:{}/{db}", self.local_host, self.local_port)
            }
            EndpointProtocol::Mtls => format!("tcp://{}:{}", self.local_host, self.local_port),
        }
    }
}

/// Runtime status reported per configured protocol endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EndpointRuntimeState {
    Stopped,
    Listening { bound_addr: String },
    PortCollision { port: u16, message: String },
    Error { message: String },
}

/// Per-vault persistence store for fixed protocol endpoint configs so ports survive restarts.
pub struct ProtocolEndpointStore;

impl ProtocolEndpointStore {
    #[must_use]
    pub fn path_for_vault(data_dir: &Path, vault_id: &str) -> PathBuf {
        let digest = arxiph_crypto::keyed_domain_digest(
            "arxiph.v1.protocol-endpoints.vault",
            vault_id.as_bytes(),
        );
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        data_dir.join(format!("protocol-endpoints-{hex}.json"))
    }

    pub fn load(data_dir: &Path, vault_id: &str) -> Result<Vec<ProtocolEndpointConfig>, String> {
        let path = Self::path_for_vault(data_dir, vault_id);
        if !check_regular_or_missing(&path)? {
            return Ok(Vec::new());
        }
        let raw = read_regular_file_to_string(&path)?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid protocol endpoints JSON: {e}"))
    }

    pub fn save(
        data_dir: &Path,
        vault_id: &str,
        configs: &[ProtocolEndpointConfig],
    ) -> Result<PathBuf, String> {
        let path = Self::path_for_vault(data_dir, vault_id);
        let json = serde_json::to_string_pretty(configs)
            .map_err(|e| format!("failed to serialize protocol endpoints: {e}"))?;
        write_private_file_atomic(&path, json.as_bytes(), true)?;
        Ok(path)
    }
}

/// Optional TLS overrides for hermetic loopback tests (custom upstream server root CAs and
/// post-quantum TLS security level).
#[derive(Clone)]
pub struct EndpointTlsOverrides {
    /// Custom root CA DER certificates trusted when opening upstream TLS/mTLS connections.
    pub extra_root_certs_der: Vec<CertificateDer<'static>>,
    /// Optional SNI override per endpoint id.
    pub server_name_overrides: BTreeMap<String, String>,
    /// Post-quantum TLS 1.3 security level enforced on upstream connections.
    pub security_level: arxiph_crypto::SecurityLevel,
}

impl Default for EndpointTlsOverrides {
    fn default() -> Self {
        Self {
            extra_root_certs_der: Vec::new(),
            server_name_overrides: BTreeMap::new(),
            security_level: arxiph_crypto::SecurityLevel::Standard,
        }
    }
}
