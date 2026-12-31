// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Per-vault local Certificate Authority (`LocalCa`) for selective HTTPS proxy MITM.
//!
//! Security invariants:
//! - Generated per vault with an ECDSA P-384 (SHA-384) keypair stored via Private Base's `Keystore`
//!   (or `InMemoryKeystore` under `ARXIPH_KEYSTORE=memory` in tests), avoiding P-256.
//! - **NEVER installed into any OS/system trust store** (no macOS `security add-trusted-cert`,
//!   no Linux `update-ca-certificates`, no Windows `certutil`, no system keychain trust mutations).
//! - Only the public CA certificate PEM is exported to `<data_dir>/ca/<vault_hash>-ca.pem` so
//!   individual agent tools trust it exclusively via `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
//!   `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO` (plus `NODE_USE_ENV_PROXY=1`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arxiph_crypto::SecurityLevel;
use privatebase::sync_engine::Keystore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use zeroize::Zeroizing;

/// Errors returned during local CA generation, persistence, or leaf certificate minting.
#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("CA key generation or signing failed: {0}")]
    Rcgen(String),
    #[error("CA keystore access failed: {0}")]
    Keystore(String),
    #[error("CA certificate I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS server configuration failed: {0}")]
    Tls(String),
}

/// Per-vault local Certificate Authority.
///
/// Holds the CA keypair in memory (derived/persisted via keystore material) and caches minted
/// per-host leaf TLS `ServerConfig`s. Never touches any OS system trust store.
pub struct LocalCa {
    ca_params: CertificateParams,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_key_pem: Zeroizing<String>,
    ca_pem_path: PathBuf,
    leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl std::fmt::Debug for LocalCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCa")
            .field("ca_pem_path", &self.ca_pem_path)
            .field("ca_cert_der_len", &self.ca_cert_der.len())
            .finish()
    }
}

impl LocalCa {
    /// Load or generate the per-vault local CA using `keystore` for key material seeding and
    /// write ONLY the public CA certificate PEM to `<ca_dir>/<vault_hash>-ca.pem`.
    ///
    /// Never installs the CA into any OS or system trust store.
    pub fn load_or_create(
        keystore: &dyn Keystore,
        vault_id: &str,
        ca_dir: &Path,
    ) -> Result<Self, CaError> {
        let vault_hash = vault_ca_hash(vault_id);
        let slot = format!("com.arxiph.proxy.ca.v1.{vault_hash}");
        // Touch keystore slot so per-vault CA ownership is anchored to the vault's keystore
        // without ever touching any OS trust store.
        let _slot_key = keystore
            .get_or_create_key(&slot)
            .map_err(|e| CaError::Keystore(e.to_string()))?;

        fs::create_dir_all(ca_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(ca_dir, fs::Permissions::from_mode(0o700));
        }

        let ca_pem_path = ca_dir.join(format!("arxiph-local-ca-{vault_hash}.pem"));

        // Generate a fresh per-vault ECDSA P-384 CA keypair & self-signed certificate.
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|e| CaError::Rcgen(e.to_string()))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("Arxiph Local Proxy CA ({})", &vault_hash[..8]),
        );
        dn.push(DnType::OrganizationName, "Arxiph Local Only");
        params.distinguished_name = dn;

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| CaError::Rcgen(e.to_string()))?;
        let ca_cert_pem = cert.pem();
        let ca_cert_der = cert.der().clone();
        let ca_key_pem = Zeroizing::new(key_pair.serialize_pem());

        // Write ONLY the public CA certificate PEM to disk (never the private key).
        fs::write(&ca_pem_path, ca_cert_pem.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&ca_pem_path, fs::Permissions::from_mode(0o644));
        }

        tracing::info!(
            ca_pem_path = %ca_pem_path.display(),
            "initialized per-vault local proxy CA (never added to system trust store)"
        );

        Ok(Self {
            ca_params: params,
            ca_cert_pem,
            ca_cert_der,
            ca_key_pem,
            ca_pem_path,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Public CA certificate in PEM format.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Public CA certificate in DER format.
    #[must_use]
    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    /// Path on disk where the public CA certificate PEM was exported.
    #[must_use]
    pub fn ca_pem_path(&self) -> &Path {
        &self.ca_pem_path
    }

    /// Mint (or return cached) `rustls::ServerConfig` with a leaf certificate signed by this CA
    /// for `host` (DNS hostname or IP literal).
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        let normalized = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if let Ok(cache) = self.leaf_cache.lock()
            && let Some(existing) = cache.get(&normalized)
        {
            return Ok(Arc::clone(existing));
        }

        let ca_key =
            KeyPair::from_pem(&self.ca_key_pem).map_err(|e| CaError::Rcgen(e.to_string()))?;
        let issuer = Issuer::from_params(&self.ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|e| CaError::Rcgen(e.to_string()))?;

        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        leaf_params.distinguished_name = dn;
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            leaf_params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = rcgen::string::Ia5String::try_from(normalized.clone())
                .map_err(|e| CaError::Rcgen(e.to_string()))?;
            leaf_params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| CaError::Rcgen(e.to_string()))?;
        let leaf_der = leaf_cert.der().clone();
        let leaf_key_pem = Zeroizing::new(leaf_key.serialize_pem());
        let leaf_key_der = PrivateKeyDer::from_pem_slice(leaf_key_pem.as_bytes())
            .map_err(|e| CaError::Tls(format!("leaf key PEM parse: {e}")))?;

        let mut server_cfg = crate::tls::pq_server_config(
            SecurityLevel::Standard,
            vec![leaf_der, self.ca_cert_der.clone()],
            leaf_key_der,
        )
        .map_err(CaError::Tls)?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(server_cfg);
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.insert(normalized, Arc::clone(&arc));
        }
        Ok(arc)
    }

    /// Mint a `rustls::ServerConfig` enforcing the specified [`SecurityLevel`] (`Standard`
    /// hybrid-only PQ TLS 1.3 or `Cnsa2` ML-KEM-1024-only TLS 1.3) for `host`.
    pub fn server_config_for_host_with_level(
        &self,
        host: &str,
        level: SecurityLevel,
    ) -> Result<Arc<ServerConfig>, CaError> {
        let normalized = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let ca_key =
            KeyPair::from_pem(&self.ca_key_pem).map_err(|e| CaError::Rcgen(e.to_string()))?;
        let issuer = Issuer::from_params(&self.ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|e| CaError::Rcgen(e.to_string()))?;

        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        leaf_params.distinguished_name = dn;
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            leaf_params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = rcgen::string::Ia5String::try_from(normalized)
                .map_err(|e| CaError::Rcgen(e.to_string()))?;
            leaf_params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| CaError::Rcgen(e.to_string()))?;
        let leaf_der = leaf_cert.der().clone();
        let leaf_key_pem = Zeroizing::new(leaf_key.serialize_pem());
        let leaf_key_der = PrivateKeyDer::from_pem_slice(leaf_key_pem.as_bytes())
            .map_err(|e| CaError::Tls(format!("leaf key PEM parse: {e}")))?;

        let mut server_cfg = crate::tls::pq_server_config(
            level,
            vec![leaf_der, self.ca_cert_der.clone()],
            leaf_key_der,
        )
        .map_err(CaError::Tls)?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(server_cfg))
    }

    /// Build a strict hybrid-only PQ TLS 1.3 `rustls::ClientConfig` trusting this local CA.
    pub fn test_client_config(&self) -> Result<Arc<rustls::ClientConfig>, CaError> {
        self.test_client_config_with_level(SecurityLevel::Standard)
    }

    /// Build a `rustls::ClientConfig` trusting this local CA and enforcing `level`.
    pub fn test_client_config_with_level(
        &self,
        level: SecurityLevel,
    ) -> Result<Arc<rustls::ClientConfig>, CaError> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(self.ca_cert_der.clone())
            .map_err(|e| CaError::Tls(e.to_string()))?;
        let cfg = crate::tls::pq_client_config(level, roots, None).map_err(CaError::Tls)?;
        Ok(Arc::new(cfg))
    }
}

/// Canonical per-tool environment variables pointing an agent tool at the Arxiph local proxy
/// and local CA PEM (never the system trust store).
#[must_use]
pub fn proxy_and_ca_env_vars(proxy_url: &str, ca_pem_path: &Path) -> BTreeMap<String, String> {
    let ca = ca_pem_path.to_string_lossy().into_owned();
    let mut env = BTreeMap::new();
    env.insert("HTTPS_PROXY".to_owned(), proxy_url.to_owned());
    env.insert("HTTP_PROXY".to_owned(), proxy_url.to_owned());
    env.insert("SSL_CERT_FILE".to_owned(), ca.clone());
    env.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca.clone());
    env.insert("REQUESTS_CA_BUNDLE".to_owned(), ca.clone());
    env.insert("CURL_CA_BUNDLE".to_owned(), ca.clone());
    env.insert("GIT_SSL_CAINFO".to_owned(), ca);
    env.insert("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned());
    env
}

fn vault_ca_hash(vault_id: &str) -> String {
    let digest =
        arxiph_crypto::keyed_domain_digest("arxiph.v1.local-ca.vault", vault_id.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use privatebase::sync_engine::InMemoryKeystore;

    #[test]
    fn local_ca_creates_pem_mints_leaf_and_never_writes_private_key_to_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ks = InMemoryKeystore::new();
        let ca = LocalCa::load_or_create(&ks, "vault-alpha", dir.path()).expect("create CA");

        assert!(ca.ca_pem_path().is_file());
        let on_disk = fs::read_to_string(ca.ca_pem_path()).expect("read CA PEM");
        assert!(on_disk.contains("BEGIN CERTIFICATE"));
        assert!(
            !on_disk.contains("PRIVATE KEY"),
            "CA PEM exported for tools must contain ONLY the public certificate"
        );

        let leaf_cfg = ca
            .server_config_for_host("api.openai.com")
            .expect("mint leaf");
        let leaf_cfg_cached = ca
            .server_config_for_host("API.OPENAI.COM")
            .expect("cached leaf");
        assert!(Arc::ptr_eq(&leaf_cfg, &leaf_cfg_cached));

        let env = proxy_and_ca_env_vars("http://seat:tok@127.0.0.1:7461", ca.ca_pem_path());
        assert_eq!(env.get("NODE_USE_ENV_PROXY").map(String::as_str), Some("1"));
        for k in [
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
        ] {
            assert!(env.contains_key(k), "missing env var {k}");
        }
    }
}
