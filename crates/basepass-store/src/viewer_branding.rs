// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client-side configuration for Private Base's Branded Link Viewer (`ViewerReleaseKind::Theme`).
//!
//! Private Base serves BasePass's developer-signed data-only theme release (`web/branded-viewer/`)
//! over its audited stock Send/Request viewer bundle at:
//! - `https://privatebase.io/s/b/<app_id>/<key_id>/` (default Private Base origin), or
//! - `https://<hosted_viewer_host>/s/b/<app_id>/<key_id>/` (when an app custom domain is active).
//!
//! This module carries only public pinning metadata (`app_id`, 64-hex `key_id`, optional bare
//! hostname) and zero secrets. By default `key_id` is `None` until the owner provisions a
//! developer viewer signing key (`pb viewer keys create`) and publishes release `seq = 1`
//! (`pb viewer publish`), and can be enabled immediately via `BASEPASS_PRIVATEBASE_VIEWER_KEY_ID`
//! and `BASEPASS_PRIVATEBASE_VIEWER_HOST`.

use privatebase::sync_engine::links::hosted_viewer::{
    effective_link_base, validate_branded_viewer_pin, validate_hosted_viewer_host,
};
use privatebase::{BrandedViewerPin, LinkConfig};
use serde::{Deserialize, Serialize};

use crate::{BasePassVault, PrivateBaseProjectConfig, StoreError};

/// Environment variable setting the 64-hex developer viewer signing key ID pin
/// (`BASEPASS_PRIVATEBASE_*`).
pub const ENV_PRIVATEBASE_VIEWER_KEY_ID: &str = "BASEPASS_PRIVATEBASE_VIEWER_KEY_ID";

/// Environment variable setting an optional custom hosted viewer domain (bare hostname,
/// e.g. `send.basepass.app`).
pub const ENV_PRIVATEBASE_VIEWER_HOST: &str = "BASEPASS_PRIVATEBASE_VIEWER_HOST";

/// Client-side Private Base Branded Link Viewer configuration (public pin + optional custom host;
/// zero secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandedViewerConfig {
    /// 64-char lowercase hex hybrid verifying key ID from `pb viewer keys create` (`None` until
    /// published).
    pub key_id: Option<String>,
    /// Optional bare custom hostname (`hosted_viewer_host`, e.g. `"send.basepass.app"`).
    pub hosted_viewer_host: Option<String>,
}

impl BrandedViewerConfig {
    /// Load branded viewer configuration from process environment variables
    /// (`BASEPASS_PRIVATEBASE_VIEWER_KEY_ID` and `BASEPASS_PRIVATEBASE_VIEWER_HOST`).
    ///
    /// Empty or whitespace-only values are treated as unset (`None`).
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Hermetic resolver accepting a custom lookup function (used by unit/integration tests
    /// without mutating global process environment state).
    #[must_use]
    pub fn from_env_with<F: FnMut(&str) -> Option<String>>(mut lookup: F) -> Self {
        let mut read = |name: &str| -> Option<String> {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        Self {
            key_id: read(ENV_PRIVATEBASE_VIEWER_KEY_ID),
            hosted_viewer_host: read(ENV_PRIVATEBASE_VIEWER_HOST),
        }
    }

    /// Returns `true` when a developer viewer signing key ID pin is configured.
    #[must_use]
    pub fn is_branded(&self) -> bool {
        self.key_id.is_some()
    }

    /// Validate and normalize the [`BrandedViewerPin`] for `project_cfg.app_id`, returning `None`
    /// when `self.key_id` is unset.
    ///
    /// Fails with `E7824` ([`StoreError::Link`]) if `project_cfg.app_id` is not 32 ASCII hex
    /// characters or `self.key_id` is not 64 ASCII hex characters.
    pub fn branded_pin(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<Option<BrandedViewerPin>, StoreError> {
        let Some(ref raw_key_id) = self.key_id else {
            return Ok(None);
        };
        let raw_pin = BrandedViewerPin {
            app_id: project_cfg.app_id.clone(),
            key_id: raw_key_id.clone(),
        };
        let validated =
            validate_branded_viewer_pin(&raw_pin).map_err(StoreError::from_privatebase)?;
        Ok(Some(validated))
    }

    /// Build a validated [`privatebase::LinkConfig`] using `project_cfg.app_id` and this viewer
    /// config, leaving `link_base` at default so Private Base's `effective_link_base` produces
    /// `https://privatebase.io/s/b/<app_id>/<key_id>/` or `https://<host>/s/b/<app_id>/<key_id>/`.
    pub fn to_privatebase_link_config(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<LinkConfig, StoreError> {
        let branded_viewer = self.branded_pin(project_cfg)?;
        let hosted_viewer_host = match self.hosted_viewer_host {
            Some(ref raw_host) => {
                let normalized =
                    validate_hosted_viewer_host(raw_host).map_err(StoreError::from_privatebase)?;
                Some(normalized)
            }
            None => None,
        };

        let cfg = LinkConfig {
            hosted_viewer_host,
            branded_viewer,
            ..LinkConfig::default()
        };
        // Re-verify through Private Base's canonical resolver so the returned LinkConfig is
        // guaranteed to pass `PrivateBase::set_link_config`.
        let _ = effective_link_base(&cfg).map_err(StoreError::from_privatebase)?;
        Ok(cfg)
    }

    /// Merge this branded viewer configuration onto an existing [`privatebase::LinkConfig`],
    /// preserving transport settings (`lan`, `lan_port`, `lan_host`, `relay_ws_url`, `store`).
    ///
    /// Preserves Private Base's mutual-exclusion rules: combining a non-default `base.link_base`
    /// with `key_id` fails with `E7824`, and combining it with `hosted_viewer_host` fails with
    /// `E8917`.
    pub fn apply_to_link_config(
        &self,
        mut base: LinkConfig,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<LinkConfig, StoreError> {
        let validated = self.to_privatebase_link_config(project_cfg)?;
        base.branded_viewer = validated.branded_viewer;
        base.hosted_viewer_host = validated.hosted_viewer_host;
        let _ = effective_link_base(&base).map_err(StoreError::from_privatebase)?;
        Ok(base)
    }

    /// Apply this branded viewer configuration to an open [`BasePassVault`]'s active Private Base
    /// [`LinkConfig`], preserving existing LAN/relay/store settings.
    pub fn apply_to_vault(
        &self,
        vault: &BasePassVault,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<LinkConfig, StoreError> {
        let current = vault
            .privatebase()
            .link_config()
            .map_err(StoreError::from_privatebase)?;
        let updated = self.apply_to_link_config(current, project_cfg)?;
        vault
            .privatebase()
            .set_link_config(updated.clone())
            .map_err(StoreError::from_privatebase)?;
        Ok(updated)
    }

    /// Compute the expected viewer base URL string (for diagnostics, Send/Request previews,
    /// and `pb viewer verify`).
    pub fn resolved_viewer_base_url(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<String, StoreError> {
        let cfg = self.to_privatebase_link_config(project_cfg)?;
        effective_link_base(&cfg).map_err(StoreError::from_privatebase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_PRIVATEBASE_APP_ID;

    const SAMPLE_KEY_ID_UPPER: &str =
        "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    const SAMPLE_KEY_ID_LOWER: &str =
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    #[test]
    fn default_config_is_unpinned_and_uses_default_privatebase_viewer() {
        let project_cfg = PrivateBaseProjectConfig::default();
        let cfg = BrandedViewerConfig::default();
        assert!(!cfg.is_branded());
        assert_eq!(cfg.key_id, None);
        assert_eq!(cfg.hosted_viewer_host, None);

        let link_cfg = cfg
            .to_privatebase_link_config(&project_cfg)
            .expect("default viewer config must validate");
        assert_eq!(link_cfg.branded_viewer, None);
        assert_eq!(link_cfg.hosted_viewer_host, None);
        assert_eq!(
            cfg.resolved_viewer_base_url(&project_cfg)
                .expect("default base URL"),
            "https://privatebase.io/s/"
        );
    }

    #[test]
    fn env_loader_trims_and_ignores_blank_values() {
        let empty = BrandedViewerConfig::from_env_with(|_| Some("   ".to_owned()));
        assert_eq!(empty, BrandedViewerConfig::default());

        let populated = BrandedViewerConfig::from_env_with(|key| match key {
            ENV_PRIVATEBASE_VIEWER_KEY_ID => Some(format!("  {SAMPLE_KEY_ID_UPPER}  ")),
            ENV_PRIVATEBASE_VIEWER_HOST => Some("  Send.BasePass.APP  ".to_owned()),
            _ => None,
        });
        assert_eq!(populated.key_id.as_deref(), Some(SAMPLE_KEY_ID_UPPER));
        assert_eq!(
            populated.hosted_viewer_host.as_deref(),
            Some("Send.BasePass.APP")
        );

        let project_cfg = PrivateBaseProjectConfig::default();
        let resolved = populated
            .resolved_viewer_base_url(&project_cfg)
            .expect("normalized branded custom host URL");
        let expected = format!(
            "https://send.basepass.app/s/b/{DEFAULT_PRIVATEBASE_APP_ID}/{SAMPLE_KEY_ID_LOWER}/"
        );
        assert_eq!(resolved, expected);
    }
}
