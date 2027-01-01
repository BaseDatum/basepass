// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client-side configuration for Private Base's Branded Link Viewer (`ViewerReleaseKind::Theme`).
//!
//! Private Base serves Arxiph's developer-signed data-only theme release (`web/branded-viewer/`)
//! over its audited stock Send/Request viewer bundle on the canonical Arxiph link domain
//! (`https://link.arxiph.com`):
//! - `https://link.arxiph.com/s/` (default unpinned viewer), or
//! - `https://link.arxiph.com/s/b/<app_id>/<key_id>/` (when a viewer signing key ID is pinned),
//! - or `https://<hosted_viewer_host>/s/...` when overridden in config or via
//!   `ARXIPH_LINK_HOST` / `ARXIPH_PRIVATEBASE_VIEWER_HOST` for tests.
//!
//! This module carries only public pinning metadata (`app_id`, 64-hex `key_id`, bare hostname)
//! and zero secrets. By default `hosted_viewer_host` is `Some("link.arxiph.com")` and `key_id`
//! is Arxiph's registered signing key ([`DEFAULT_VIEWER_KEY_ID`]), so links resolve to
//! `https://link.arxiph.com/s/b/<app_id>/<key_id>/`. A non-default `ARXIPH_PRIVATEBASE_APP_ID`
//! drops the default pin (that key signs only Arxiph's production app's releases) unless
//! `ARXIPH_PRIVATEBASE_VIEWER_KEY_ID` names a key for that app.

#[cfg(feature = "full")]
use privatebase::sync_engine::links::hosted_viewer::{
    effective_link_base, validate_branded_viewer_pin, validate_hosted_viewer_host,
};
#[cfg(feature = "full")]
use privatebase::{BrandedViewerPin, LinkConfig};
use serde::{Deserialize, Serialize};

#[cfg(feature = "full")]
use crate::{ArxiphVault, PrivateBaseProjectConfig, StoreError};
use crate::{DEFAULT_LINK_HOST, ENV_LINK_HOST};
use arxiph_core::{DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_VIEWER_KEY_ID, ENV_PRIVATEBASE_APP_ID};

/// Environment variable setting the 64-hex developer viewer signing key ID pin
/// (`ARXIPH_PRIVATEBASE_*`).
pub const ENV_PRIVATEBASE_VIEWER_KEY_ID: &str = "ARXIPH_PRIVATEBASE_VIEWER_KEY_ID";

/// Environment variable setting a custom hosted viewer domain override (bare hostname,
/// defaults to `link.arxiph.com`).
pub const ENV_PRIVATEBASE_VIEWER_HOST: &str = "ARXIPH_PRIVATEBASE_VIEWER_HOST";

/// Client-side Private Base Branded Link Viewer configuration (public pin + link host;
/// zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandedViewerConfig {
    /// 64-char hex hybrid verifying key ID from `pb viewer keys create` (defaults to
    /// [`DEFAULT_VIEWER_KEY_ID`]; `None` leaves links on the unbranded `/s/` viewer).
    pub key_id: Option<String>,
    /// Bare hostname (`hosted_viewer_host`, defaults to `Some("link.arxiph.com")`; overridable
    /// in config for tests).
    pub hosted_viewer_host: Option<String>,
}

impl Default for BrandedViewerConfig {
    fn default() -> Self {
        Self {
            key_id: Some(DEFAULT_VIEWER_KEY_ID.to_owned()),
            hosted_viewer_host: Some(DEFAULT_LINK_HOST.to_owned()),
        }
    }
}

impl BrandedViewerConfig {
    /// Load branded viewer configuration from process environment variables
    /// (`ARXIPH_PRIVATEBASE_VIEWER_KEY_ID`, `ARXIPH_PRIVATEBASE_VIEWER_HOST`, and
    /// `ARXIPH_LINK_HOST`), defaulting the link host to `link.arxiph.com`.
    ///
    /// The key ID defaults to [`DEFAULT_VIEWER_KEY_ID`] only while `ARXIPH_PRIVATEBASE_APP_ID`
    /// is unset or Arxiph's production app ID. Empty or whitespace-only values are treated as
    /// unset.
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

        let default_app = read(ENV_PRIVATEBASE_APP_ID)
            .is_none_or(|id| id.eq_ignore_ascii_case(DEFAULT_PRIVATEBASE_APP_ID));
        Self {
            key_id: read(ENV_PRIVATEBASE_VIEWER_KEY_ID)
                .or_else(|| default_app.then(|| DEFAULT_VIEWER_KEY_ID.to_owned())),
            hosted_viewer_host: read(ENV_PRIVATEBASE_VIEWER_HOST)
                .or_else(|| read(ENV_LINK_HOST))
                .or_else(|| Some(DEFAULT_LINK_HOST.to_owned())),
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
    #[cfg(feature = "full")]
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
    /// `https://link.arxiph.com/s/` or `https://<host>/s/b/<app_id>/<key_id>/`.
    #[cfg(feature = "full")]
    pub fn to_privatebase_link_config(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<LinkConfig, StoreError> {
        let branded_viewer = self.branded_pin(project_cfg)?;
        let raw_host = self
            .hosted_viewer_host
            .as_deref()
            .unwrap_or(DEFAULT_LINK_HOST);
        let hosted_viewer_host =
            Some(validate_hosted_viewer_host(raw_host).map_err(StoreError::from_privatebase)?);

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
    #[cfg(feature = "full")]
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

    /// Apply this branded viewer configuration to an open [`ArxiphVault`]'s active Private Base
    /// [`LinkConfig`], preserving existing LAN/relay/store settings.
    #[cfg(feature = "full")]
    pub fn apply_to_vault(
        &self,
        vault: &ArxiphVault,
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
    #[cfg(feature = "full")]
    pub fn resolved_viewer_base_url(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<String, StoreError> {
        let cfg = self.to_privatebase_link_config(project_cfg)?;
        effective_link_base(&cfg).map_err(StoreError::from_privatebase)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::DEFAULT_PRIVATEBASE_APP_ID;

    const SAMPLE_KEY_ID_UPPER: &str =
        "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    const SAMPLE_KEY_ID_LOWER: &str =
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    #[test]
    fn default_config_pins_arxiph_signing_key_on_default_link_domain() {
        let project_cfg = PrivateBaseProjectConfig::default();
        let cfg = BrandedViewerConfig::default();
        assert!(cfg.is_branded());
        assert_eq!(cfg.key_id.as_deref(), Some(DEFAULT_VIEWER_KEY_ID));
        assert_eq!(cfg.hosted_viewer_host.as_deref(), Some("link.arxiph.com"));
        assert_eq!(BrandedViewerConfig::from_env_with(|_| None), cfg);

        let link_cfg = cfg
            .to_privatebase_link_config(&project_cfg)
            .expect("default viewer config must validate");
        let pin = link_cfg.branded_viewer.expect("default pin");
        assert_eq!(pin.app_id, DEFAULT_PRIVATEBASE_APP_ID);
        assert_eq!(pin.key_id, DEFAULT_VIEWER_KEY_ID);
        assert_eq!(
            cfg.resolved_viewer_base_url(&project_cfg)
                .expect("default base URL"),
            "https://link.arxiph.com/s/b/16b298ce987a15b1100107555f7a8ca2/\
             1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259/"
        );

        let unpinned = BrandedViewerConfig {
            key_id: None,
            ..cfg
        };
        assert_eq!(
            unpinned
                .resolved_viewer_base_url(&project_cfg)
                .expect("unpinned base URL"),
            "https://link.arxiph.com/s/"
        );
    }

    #[test]
    fn other_app_id_drops_the_default_pin_unless_a_key_is_given() {
        let other_app = "0123456789abcdef0123456789abcdef";
        let cfg = BrandedViewerConfig::from_env_with(|key| {
            (key == ENV_PRIVATEBASE_APP_ID).then(|| other_app.to_owned())
        });
        assert_eq!(cfg.key_id, None);

        let same_app_upper = BrandedViewerConfig::from_env_with(|key| {
            (key == ENV_PRIVATEBASE_APP_ID).then(|| DEFAULT_PRIVATEBASE_APP_ID.to_uppercase())
        });
        assert_eq!(
            same_app_upper.key_id.as_deref(),
            Some(DEFAULT_VIEWER_KEY_ID)
        );

        let explicit = BrandedViewerConfig::from_env_with(|key| match key {
            ENV_PRIVATEBASE_APP_ID => Some(other_app.to_owned()),
            ENV_PRIVATEBASE_VIEWER_KEY_ID => Some(SAMPLE_KEY_ID_LOWER.to_owned()),
            _ => None,
        });
        assert_eq!(explicit.key_id.as_deref(), Some(SAMPLE_KEY_ID_LOWER));
    }

    #[test]
    fn env_loader_trims_and_ignores_blank_values() {
        let empty = BrandedViewerConfig::from_env_with(|_| Some("   ".to_owned()));
        assert_eq!(empty, BrandedViewerConfig::default());

        let populated = BrandedViewerConfig::from_env_with(|key| match key {
            ENV_PRIVATEBASE_VIEWER_KEY_ID => Some(format!("  {SAMPLE_KEY_ID_UPPER}  ")),
            ENV_PRIVATEBASE_VIEWER_HOST => Some("  Link.Arxiph.COM  ".to_owned()),
            _ => None,
        });
        assert_eq!(populated.key_id.as_deref(), Some(SAMPLE_KEY_ID_UPPER));
        assert_eq!(
            populated.hosted_viewer_host.as_deref(),
            Some("Link.Arxiph.COM")
        );

        let project_cfg = PrivateBaseProjectConfig::default();
        let resolved = populated
            .resolved_viewer_base_url(&project_cfg)
            .expect("normalized branded custom host URL");
        let expected = format!(
            "https://link.arxiph.com/s/b/{DEFAULT_PRIVATEBASE_APP_ID}/{SAMPLE_KEY_ID_LOWER}/"
        );
        assert_eq!(resolved, expected);
    }
}
