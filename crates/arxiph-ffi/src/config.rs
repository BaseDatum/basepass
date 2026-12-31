// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Default Private Base client project configuration for Arxiph mobile hosts (`arxiph-ffi`,
//! Seam §4.7).
//!
//! Embeds only public client-side identifiers (the Arxiph Private Base project `app_id`,
//! public publishable key, region, environment, optional relay and virtual-device endpoints,
//! and Send/Request link domain), overridable via environment variables. Never embeds any
//! secret key, never references hosted OIDC/JWKS auth, and never calls a control-plane API.

// UniFFI 0.31 `#[derive(uniffi::Record)]` and `#[uniffi::export]` expand to sibling
// `unsafe impl FfiConverter` and `unsafe extern "C" fn` items; this module contains zero
// handwritten `unsafe` code.
#![allow(unsafe_code)]

pub use arxiph_store::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_LINK_HOST,
    ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_PUBLISHABLE_KEY,
    ENV_PRIVATEBASE_REGION, PrivateBaseProjectConfig,
};

/// Public client-side Private Base project configuration exported to Swift and Kotlin hosts
/// (Seam §4.7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClientConfig {
    /// 32-char lowercase hex Private Base project `app_id`.
    pub app_id: String,
    /// Public publishable key (`pb_pub_...`) safe for mobile client embedding.
    pub publishable_key: String,
    /// Deployment region (default `"eu-central"`).
    pub region: String,
    /// Deployment environment (default `"production"`).
    pub environment: String,
    /// Optional Private Base relay endpoint (`https://...` or `tcp://...`).
    pub relay_endpoint: Option<String>,
    /// Optional Private Base virtual-device endpoint (`tls://...`, `tcp://...`, or `host:port`).
    pub virtual_device: Option<String>,
    /// Send/Request link domain hostname (default `"link.arxiph.com"`).
    pub link_host: String,
    /// Resolved Send/Request link viewer base URL (default `"https://link.arxiph.com/s/"`).
    pub link_base_url: String,
}

impl From<PrivateBaseProjectConfig> for FfiClientConfig {
    fn from(cfg: PrivateBaseProjectConfig) -> Self {
        let link_base_url = cfg.link_base_url();
        Self {
            app_id: cfg.app_id,
            publishable_key: cfg.publishable_key,
            region: cfg.region,
            environment: cfg.environment,
            relay_endpoint: cfg.relay_endpoint,
            virtual_device: cfg.virtual_device,
            link_host: cfg.link_host,
            link_base_url,
        }
    }
}

impl From<FfiClientConfig> for PrivateBaseProjectConfig {
    fn from(cfg: FfiClientConfig) -> Self {
        let mut out = Self::default();
        if !cfg.app_id.trim().is_empty() {
            out.app_id = cfg.app_id.trim().to_owned();
        }
        if !cfg.publishable_key.trim().is_empty() {
            out.publishable_key = cfg.publishable_key.trim().to_owned();
        }
        if !cfg.region.trim().is_empty() {
            out.region = cfg.region.trim().to_owned();
        }
        if !cfg.environment.trim().is_empty() {
            out.environment = cfg.environment.trim().to_owned();
        }
        out.relay_endpoint = cfg
            .relay_endpoint
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        out.virtual_device = cfg
            .virtual_device
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if !cfg.link_host.trim().is_empty() {
            out.link_host = cfg.link_host.trim().to_owned();
        }
        out
    }
}

impl Default for FfiClientConfig {
    fn default() -> Self {
        Self::from(PrivateBaseProjectConfig::default())
    }
}

/// Resolve client configuration from built-in defaults plus an injectable environment lookup.
#[cfg(test)]
pub(crate) fn resolve_client_config_with<F>(env_lookup: F) -> FfiClientConfig
where
    F: FnMut(&str) -> Option<String>,
{
    FfiClientConfig::from(PrivateBaseProjectConfig::from_env_with(env_lookup))
}

/// Resolve the active Arxiph Private Base client configuration from built-in defaults and any
/// `ARXIPH_PRIVATEBASE_*` / `PRIVATEBASE_*` / `ARXIPH_LINK_HOST` environment overrides
/// (Seam §4.7).
#[uniffi::export]
#[must_use]
pub fn resolve_client_config() -> FfiClientConfig {
    FfiClientConfig::from(PrivateBaseProjectConfig::from_env())
}

/// Backwards-compatible alias for [`resolve_client_config`].
#[uniffi::export]
#[must_use]
pub fn default_client_config() -> FfiClientConfig {
    resolve_client_config()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_defaults_match_arxiph_production_project() {
        let cfg = resolve_client_config_with(|_| None);
        assert_eq!(cfg.app_id, "16b298ce987a15b1100107555f7a8ca2");
        assert_eq!(
            cfg.publishable_key,
            "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
        );
        assert_eq!(cfg.region, "eu-central");
        assert_eq!(cfg.environment, "production");
        assert_eq!(cfg.link_host, "link.arxiph.com");
        assert_eq!(cfg.link_base_url, "https://link.arxiph.com/s/");
        // Production resolution always has a relay path (wire v6 TLS relay).
        assert_eq!(
            cfg.relay_endpoint.as_deref(),
            Some(arxiph_store::DEFAULT_PRIVATEBASE_RELAY_URL)
        );
        assert_eq!(
            FfiClientConfig {
                relay_endpoint: None,
                ..cfg
            },
            FfiClientConfig::default()
        );
    }

    #[test]
    fn env_overrides_replace_defaults_without_hosted_auth_fields() {
        let env_cfg = resolve_client_config_with(|key| match key {
            ENV_PRIVATEBASE_APP_ID => Some("00112233445566778899aabbccddeeff".to_owned()),
            ENV_PRIVATEBASE_PUBLISHABLE_KEY => Some("pb_pub_test_override".to_owned()),
            ENV_PRIVATEBASE_REGION => Some("us-east".to_owned()),
            ENV_PRIVATEBASE_ENVIRONMENT => Some("staging".to_owned()),
            ENV_LINK_HOST => Some("staging-link.example.test".to_owned()),
            _ => None,
        });
        assert_eq!(env_cfg.app_id, "00112233445566778899aabbccddeeff");
        assert_eq!(env_cfg.publishable_key, "pb_pub_test_override");
        assert_eq!(env_cfg.region, "us-east");
        assert_eq!(env_cfg.environment, "staging");
        assert_eq!(env_cfg.link_host, "staging-link.example.test");
        assert_eq!(
            env_cfg.link_base_url,
            "https://staging-link.example.test/s/"
        );
    }
}
