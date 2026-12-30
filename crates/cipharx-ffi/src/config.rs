// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Default Private Base client project configuration for CiphArx mobile hosts (`cipharx-ffi`).
//!
//! Embeds only public client-side identifiers (the CiphArx Private Base project `app_id`,
//! public publishable key, region, environment, and OIDC/JWKS issuer URL), overridable via
//! environment variables or explicit host configuration. Never embeds any secret key and never
//! calls the Private Base control-plane API.

// UniFFI 0.31 `#[derive(uniffi::Record)]` and `#[uniffi::export]` expand to sibling
// `unsafe impl FfiConverter` and `unsafe extern "C" fn` items; this module contains zero
// handwritten `unsafe` code.
#![allow(unsafe_code)]

pub use cipharx_store::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_AUTH_ISSUER,
    DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_JWKS_URL,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_LINK_HOST,
    ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_AUTH_ISSUER, ENV_PRIVATEBASE_ENVIRONMENT,
    ENV_PRIVATEBASE_JWKS_URL, ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION,
    PrivateBaseProjectConfig,
};

/// Public client-side Private Base project configuration exported to Swift and Kotlin hosts.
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
    /// Hosted auth issuer base URL.
    pub auth_issuer: String,
    /// Hosted auth JWKS discovery URL (`<auth_issuer>/.well-known/jwks.json`).
    pub jwks_url: String,
    /// Send/Request link domain hostname (default `"link.cipharx.com"`).
    pub link_host: String,
    /// Resolved Send/Request link viewer base URL (default `"https://link.cipharx.com/s/"`).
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
            auth_issuer: cfg.auth_issuer,
            jwks_url: cfg.jwks_url,
            link_host: cfg.link_host,
            link_base_url,
        }
    }
}

impl Default for FfiClientConfig {
    fn default() -> Self {
        Self::from(PrivateBaseProjectConfig::default())
    }
}

fn non_empty_trimmed(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn derive_jwks_url(issuer: &str) -> String {
    format!("{}/.well-known/jwks.json", issuer.trim_end_matches('/'))
}

fn derive_link_base_url(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_LINK_BASE_URL.to_owned()
    } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        if trimmed.ends_with("/s") {
            format!("{trimmed}/")
        } else {
            format!("{trimmed}/s/")
        }
    } else {
        format!("https://{}/s/", trimmed.to_ascii_lowercase())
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

/// Return the default CiphArx Private Base client configuration, applying any non-empty
/// `CIPHARX_PRIVATEBASE_*` / `CIPHARX_LINK_HOST` environment variable overrides.
#[uniffi::export]
#[must_use]
pub fn default_client_config() -> FfiClientConfig {
    FfiClientConfig::from(PrivateBaseProjectConfig::from_env())
}

/// Merge an optional explicit [`FfiClientConfig`] override over [`default_client_config`].
///
/// Empty string fields in `overrides` fall back to the resolved default/env values.
#[must_use]
pub fn resolve_client_config(overrides: Option<FfiClientConfig>) -> FfiClientConfig {
    let base = default_client_config();
    let Some(ov) = overrides else {
        return base;
    };
    let app_id = non_empty_trimmed(Some(ov.app_id)).unwrap_or(base.app_id);
    let publishable_key =
        non_empty_trimmed(Some(ov.publishable_key)).unwrap_or(base.publishable_key);
    let region = non_empty_trimmed(Some(ov.region)).unwrap_or(base.region);
    let environment = non_empty_trimmed(Some(ov.environment)).unwrap_or(base.environment);
    let auth_issuer = non_empty_trimmed(Some(ov.auth_issuer)).unwrap_or(base.auth_issuer);
    let jwks_url =
        non_empty_trimmed(Some(ov.jwks_url)).unwrap_or_else(|| derive_jwks_url(&auth_issuer));
    let link_host = non_empty_trimmed(Some(ov.link_host)).unwrap_or(base.link_host);
    let link_base_url = non_empty_trimmed(Some(ov.link_base_url))
        .unwrap_or_else(|| derive_link_base_url(&link_host));

    FfiClientConfig {
        app_id,
        publishable_key,
        region,
        environment,
        auth_issuer,
        jwks_url,
        link_host,
        link_base_url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_defaults_match_cipharx_production_project() {
        let cfg = resolve_client_config_with(|_| None);
        assert_eq!(cfg.app_id, "16b298ce987a15b1100107555f7a8ca2");
        assert_eq!(
            cfg.publishable_key,
            "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
        );
        assert_eq!(cfg.region, "eu-central");
        assert_eq!(cfg.environment, "production");
        assert_eq!(
            cfg.auth_issuer,
            "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2"
        );
        assert_eq!(
            cfg.jwks_url,
            "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2/.well-known/jwks.json"
        );
        assert_eq!(cfg.link_host, "link.cipharx.com");
        assert_eq!(cfg.link_base_url, "https://link.cipharx.com/s/");
        assert_eq!(cfg, FfiClientConfig::default());
    }

    #[test]
    fn env_and_explicit_overrides_replace_defaults_and_derive_jwks() {
        let env_cfg = resolve_client_config_with(|key| match key {
            ENV_PRIVATEBASE_APP_ID => Some("00112233445566778899aabbccddeeff".to_owned()),
            ENV_PRIVATEBASE_PUBLISHABLE_KEY => Some("pb_pub_test_override".to_owned()),
            ENV_PRIVATEBASE_REGION => Some("us-east".to_owned()),
            ENV_PRIVATEBASE_ENVIRONMENT => Some("staging".to_owned()),
            ENV_PRIVATEBASE_AUTH_ISSUER => Some("https://staging.example.test/auth/".to_owned()),
            ENV_LINK_HOST => Some("staging-link.example.test".to_owned()),
            _ => None,
        });
        assert_eq!(env_cfg.app_id, "00112233445566778899aabbccddeeff");
        assert_eq!(env_cfg.publishable_key, "pb_pub_test_override");
        assert_eq!(env_cfg.region, "us-east");
        assert_eq!(env_cfg.environment, "staging");
        assert_eq!(env_cfg.auth_issuer, "https://staging.example.test/auth");
        assert_eq!(
            env_cfg.jwks_url,
            "https://staging.example.test/auth/.well-known/jwks.json"
        );
        assert_eq!(env_cfg.link_host, "staging-link.example.test");
        assert_eq!(
            env_cfg.link_base_url,
            "https://staging-link.example.test/s/"
        );

        let merged = resolve_client_config(Some(FfiClientConfig {
            app_id: String::new(),
            publishable_key: "pb_pub_custom_123".to_owned(),
            region: String::new(),
            environment: String::new(),
            auth_issuer: "https://custom.issuer.test/v1".to_owned(),
            jwks_url: String::new(),
            link_host: "custom-link.example.test".to_owned(),
            link_base_url: String::new(),
        }));
        assert_eq!(merged.app_id, DEFAULT_PRIVATEBASE_APP_ID);
        assert_eq!(merged.publishable_key, "pb_pub_custom_123");
        assert_eq!(
            merged.jwks_url,
            "https://custom.issuer.test/v1/.well-known/jwks.json"
        );
        assert_eq!(merged.link_host, "custom-link.example.test");
        assert_eq!(merged.link_base_url, "https://custom-link.example.test/s/");
    }
}
