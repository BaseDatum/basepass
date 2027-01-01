// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Arxiph Branded Link Viewer configuration (`BrandedViewerConfig`)
//! and Private Base `BrandedViewerPin` / `LinkConfig` resolution.
//!
//! Verifies:
//! 1. Default `BrandedViewerConfig` leaves `key_id: None` and resolves to Arxiph's canonical
//!    link domain (`https://link.arxiph.com/s/`), never a hard-coded Private Base default host.
//! 2. `ARXIPH_PRIVATEBASE_VIEWER_KEY_ID`, `ARXIPH_PRIVATEBASE_VIEWER_HOST`, and
//!    `ARXIPH_LINK_HOST` env overrides resolve to `https://link.arxiph.com/s/b/<app_id>/<key_id>/`,
//!    `https://<host>/s/b/<app_id>/<key_id>/`, and `https://<host>/s/` with lowercase normalization.
//! 3. Invalid `key_id` / `app_id` pins and non-default `link_base` conflicts fail with `E7824`
//!    (`StoreError::Link { code: 7824, .. }`); invalid custom hostnames and `link_base` conflicts
//!    fail with `E8917` (`StoreError::PrivateBase { code: 8917, .. }`).
//! 4. Applying `BrandedViewerConfig` to a real open `ArxiphVault` causes both Private Base
//!    Send (`LinkMode::View`) and Request (`LINK_FLAG_COLLECT`) links with `link_base: None` to
//!    inherit the link domain / branded viewer URL while rejecting `LinkMode::Edit` with `E7807`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::requests::{
    CreateDataRequest, RequestFieldKindDto, RequestFieldSpec, RequestService,
};
use arxiph_store::sends::{CreateSendRequest, SendKind, SendService, VdShareLinkBackend};
use arxiph_store::viewer_branding::{
    BrandedViewerConfig, ENV_PRIVATEBASE_VIEWER_HOST, ENV_PRIVATEBASE_VIEWER_KEY_ID,
};
use arxiph_store::{
    ArxiphVault, DEFAULT_PRIVATEBASE_APP_ID, PrivateBaseProjectConfig, StoreError,
    VaultOpenOptions, VaultProfile,
};
use link_core::{LINK_FLAG_COLLECT, decode_link_url};
use privatebase::{
    Expiry, LinkConfig, LinkMode, LinkOptions, LinkPassword, LinkReach, LinkTarget, RequestField,
    RequestFieldKind, RequestLinkOptions,
};
use tempfile::TempDir;

const SAMPLE_KEY_ID_LOWER: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SAMPLE_KEY_ID_MIXED: &str =
    "0123456789ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef";

async fn open_test_vault() -> (TempDir, ArxiphVault) {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("branded-viewer.db");

    let pb_opts = privatebase::Options {
        keystore: privatebase::QuickstartKeystore::InMemoryTest,
        network_enabled: false,
        lan_discovery: false,
        relay_presence_discovery: false,
        ephemeral: true,
        ..privatebase::Options::default()
    };

    let opts = VaultOpenOptions {
        profile: VaultProfile::Desktop,
        vault_name: "Personal".to_owned(),
        lock_config: privatebase::LockConfig::default(),
        privatebase_options: pb_opts,
        ..VaultOpenOptions::default()
    };
    let vault = ArxiphVault::open(&db_path, opts)
        .await
        .expect("open ArxiphVault");
    let link_cfg = LinkConfig {
        lan: true,
        lan_host: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        lan_port: 0,
        relay_ws_url: Some("wss://relay.privatebase.test/v1".to_owned()),
        ..LinkConfig::default()
    };
    vault
        .privatebase()
        .set_link_config(link_cfg)
        .expect("set localhost LAN link config");
    (dir, vault)
}

#[test]
fn branded_viewer_config_resolves_all_four_url_modes_with_normalization() {
    let project_cfg = PrivateBaseProjectConfig::default();

    // 1. Unpinned -> canonical Arxiph link domain (`https://link.arxiph.com/s/`).
    let unpinned = BrandedViewerConfig {
        key_id: None,
        ..BrandedViewerConfig::default()
    };
    assert_eq!(
        unpinned
            .resolved_viewer_base_url(&project_cfg)
            .expect("unpinned default"),
        "https://link.arxiph.com/s/"
    );

    // 2. Pinned key_id with default link host -> https://link.arxiph.com/s/b/<app_id>/<key_id>/
    let pinned_default_host = BrandedViewerConfig {
        key_id: Some(SAMPLE_KEY_ID_MIXED.to_owned()),
        hosted_viewer_host: None,
    };
    let link_cfg = pinned_default_host
        .to_privatebase_link_config(&project_cfg)
        .expect("pinned default host");
    let pin = link_cfg.branded_viewer.as_ref().expect("branded pin set");
    assert_eq!(pin.app_id, DEFAULT_PRIVATEBASE_APP_ID);
    assert_eq!(pin.key_id, SAMPLE_KEY_ID_LOWER);
    assert_eq!(
        link_cfg.hosted_viewer_host.as_deref(),
        Some("link.arxiph.com")
    );
    assert_eq!(
        pinned_default_host
            .resolved_viewer_base_url(&project_cfg)
            .expect("branded link.arxiph.com URL"),
        format!("https://link.arxiph.com/s/b/{DEFAULT_PRIVATEBASE_APP_ID}/{SAMPLE_KEY_ID_LOWER}/")
    );

    // 3. Custom host override without key_id -> https://<host>/s/
    let host_only = BrandedViewerConfig {
        key_id: None,
        hosted_viewer_host: Some("Staging-Link.Arxiph.TEST".to_owned()),
    };
    assert_eq!(
        host_only
            .resolved_viewer_base_url(&project_cfg)
            .expect("custom host unbranded URL"),
        "https://staging-link.arxiph.test/s/"
    );

    // 4. Pinned key_id + custom host override -> https://<host>/s/b/<app_id>/<key_id>/
    let pinned_custom_host = BrandedViewerConfig {
        key_id: Some(SAMPLE_KEY_ID_MIXED.to_owned()),
        hosted_viewer_host: Some("Preview.Link.Arxiph.TEST".to_owned()),
    };
    let expected_custom = format!(
        "https://preview.link.arxiph.test/s/b/{DEFAULT_PRIVATEBASE_APP_ID}/{SAMPLE_KEY_ID_LOWER}/"
    );
    assert_eq!(
        pinned_custom_host
            .resolved_viewer_base_url(&project_cfg)
            .expect("branded custom host URL"),
        expected_custom
    );
}

#[test]
fn env_override_only_reads_arxiph_privatebase_prefix() {
    let cfg = BrandedViewerConfig::from_env_with(|name| match name {
        ENV_PRIVATEBASE_VIEWER_KEY_ID => Some(format!("  {SAMPLE_KEY_ID_LOWER}\n")),
        ENV_PRIVATEBASE_VIEWER_HOST => Some("\tstaging-link.arxiph.test ".to_owned()),
        _ => Some("should-not-be-read".to_owned()),
    });
    assert_eq!(cfg.key_id.as_deref(), Some(SAMPLE_KEY_ID_LOWER));
    assert_eq!(
        cfg.hosted_viewer_host.as_deref(),
        Some("staging-link.arxiph.test")
    );

    let ignored = BrandedViewerConfig::from_env_with(|name| match name {
        "PRIVATEBASE_VIEWER_KEY_ID" | "VIEWER_KEY_ID" | "PRIVATEBASE_VIEWER_HOST" => {
            Some("ignored".to_owned())
        }
        _ => None,
    });
    assert_eq!(ignored, BrandedViewerConfig::default());
}

#[test]
fn rejects_invalid_pins_with_e7824_and_invalid_hosts_with_e8917() {
    let project_cfg = PrivateBaseProjectConfig::default();

    for bad_key_id in [
        "",
        "abcd",
        "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
        "01234567-89ab-cdef-0123-456789abcdef0123456789abcdef0123456789ab",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        " 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        let cfg = BrandedViewerConfig {
            key_id: Some(bad_key_id.to_owned()),
            hosted_viewer_host: None,
        };
        let err = cfg
            .to_privatebase_link_config(&project_cfg)
            .expect_err("invalid key_id must fail with E7824");
        assert!(
            matches!(err, StoreError::Link { code: 7824, .. }),
            "expected E7824 for key_id={bad_key_id:?}, got {err:?}"
        );
    }

    // Invalid project app_id also rejects with E7824 when a viewer key_id is pinned.
    let bad_project = PrivateBaseProjectConfig {
        app_id: "not-32-hex".to_owned(),
        ..PrivateBaseProjectConfig::default()
    };
    let pinned = BrandedViewerConfig {
        key_id: Some(SAMPLE_KEY_ID_LOWER.to_owned()),
        hosted_viewer_host: None,
    };
    let app_err = pinned
        .to_privatebase_link_config(&bad_project)
        .expect_err("invalid app_id must fail with E7824");
    assert!(matches!(app_err, StoreError::Link { code: 7824, .. }));

    // Invalid hosted_viewer_host values reject with E8917.
    for bad_host in [
        "",
        "https://link.arxiph.com",
        "https://link.arxiph.com/s/",
        "link.arxiph.com/s/",
        "link.arxiph.com:443",
        "*.arxiph.com",
        "127.0.0.1",
        "localhost",
        "link.arxiph.com.",
        "-bad.arxiph.com",
    ] {
        let cfg = BrandedViewerConfig {
            key_id: Some(SAMPLE_KEY_ID_LOWER.to_owned()),
            hosted_viewer_host: Some(bad_host.to_owned()),
        };
        let err = cfg
            .to_privatebase_link_config(&project_cfg)
            .expect_err("invalid hosted_viewer_host must fail with E8917");
        assert!(
            matches!(err, StoreError::PrivateBase { code: 8917, .. }),
            "expected E8917 for host={bad_host:?}, got {err:?}"
        );
    }
}

#[test]
fn rejects_mutual_exclusion_with_non_default_link_base() {
    let project_cfg = PrivateBaseProjectConfig::default();
    let custom_base = LinkConfig {
        link_base: "https://custom.example/viewer/".to_owned(),
        ..LinkConfig::default()
    };

    let branded = BrandedViewerConfig {
        key_id: Some(SAMPLE_KEY_ID_LOWER.to_owned()),
        hosted_viewer_host: None,
    };
    let branded_err = branded
        .apply_to_link_config(custom_base.clone(), &project_cfg)
        .expect_err("non-default link_base + branded_viewer must fail with E7824");
    assert!(matches!(branded_err, StoreError::Link { code: 7824, .. }));

    let hosted = BrandedViewerConfig {
        key_id: None,
        hosted_viewer_host: Some("link.arxiph.com".to_owned()),
    };
    let hosted_err = hosted
        .apply_to_link_config(custom_base, &project_cfg)
        .expect_err("non-default link_base + hosted_viewer_host must fail with E8917");
    assert!(matches!(
        hosted_err,
        StoreError::PrivateBase { code: 8917, .. }
    ));
}

#[tokio::test]
async fn vault_send_and_request_links_inherit_branded_viewer_base_and_refuse_edit() {
    let (_dir, vault) = open_test_vault().await;
    let project_cfg = PrivateBaseProjectConfig::default();

    // Seed one ephemeral send_payloads row so `share_link_with` has a real synced target.
    vault
        .privatebase()
        .execute(
            "INSERT INTO send_payloads \
             (id, send_kind, title, payload_json, attachment_ref, hide_sender, created_at_ms) \
             VALUES (?1, 'text', 'Branded Send', ?2, NULL, 0, 1767052800000)",
            (
                "01950000-0000-7000-8000-000000000001",
                r#"{"schema_version":1,"kind":"text","hide_sender":false,"text":"hello-branded"}"#,
            ),
        )
        .expect("insert send_payloads test row");

    for (host, expected_host) in [
        (None, "link.arxiph.com"),
        (Some("staging-link.arxiph.test"), "staging-link.arxiph.test"),
    ] {
        let branding = BrandedViewerConfig {
            key_id: Some(SAMPLE_KEY_ID_LOWER.to_owned()),
            hosted_viewer_host: host.map(str::to_owned),
        };
        let applied = branding
            .apply_to_vault(&vault, &project_cfg)
            .expect("apply branded viewer config to open vault");
        assert!(applied.lan, "existing LAN config must be preserved");
        assert_eq!(applied.lan_host, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let expected_prefix = format!(
            "https://{expected_host}/s/b/{DEFAULT_PRIVATEBASE_APP_ID}/{SAMPLE_KEY_ID_LOWER}/#1"
        );

        // Send (`LinkMode::View`) inherits branded viewer base when `link_base: None`.
        let send_link = vault
            .privatebase()
            .share_link_with(
                LinkTarget::row("send_payloads", "01950000-0000-7000-8000-000000000001"),
                LinkOptions {
                    mode: LinkMode::View,
                    expires: Expiry::Default,
                    password: LinkPassword::None,
                    max_opens: None,
                    live: false,
                    allow_join: Some(false),
                    reach: LinkReach::Devices,
                    title: Some("Branded Send".to_owned()),
                    link_base: None,
                },
            )
            .await
            .expect("create branded send link");
        assert!(
            send_link.url.starts_with(&expected_prefix),
            "expected send URL prefix {expected_prefix}"
        );
        let send_frag = decode_link_url(&send_link.url).expect("decode branded send fragment");
        assert!(!send_frag.has_flag(LINK_FLAG_COLLECT));

        // Request (`LINK_FLAG_COLLECT`) also inherits the exact branded viewer base.
        let req_link = vault
            .privatebase()
            .create_request_link(RequestLinkOptions {
                title: "Branded Credential Request".to_owned(),
                message: Some("Submit staging secret".to_owned()),
                requester_label: Some("Arxiph Ops".to_owned()),
                fields: vec![RequestField {
                    name: "api_key".to_owned(),
                    label: "API Key".to_owned(),
                    kind: RequestFieldKind::Secret,
                    required: true,
                }],
                expires: Expiry::Default,
                password: LinkPassword::None,
                max_submissions: 1,
                reach: LinkReach::Devices,
                link_base: None,
            })
            .await
            .expect("create branded request link");
        assert!(
            req_link.url.starts_with(&expected_prefix),
            "expected request URL prefix {expected_prefix}"
        );
        let req_frag = decode_link_url(&req_link.url).expect("decode branded request fragment");
        assert!(req_frag.has_flag(LINK_FLAG_COLLECT));

        // Branded static viewers must refuse `LinkMode::Edit` with E7807.
        let edit_err = vault
            .privatebase()
            .share_link_with(
                LinkTarget::row("send_payloads", "01950000-0000-7000-8000-000000000001"),
                LinkOptions {
                    mode: LinkMode::Edit,
                    reach: LinkReach::Devices,
                    ..LinkOptions::default()
                },
            )
            .await
            .expect_err("branded static viewer must refuse LinkMode::Edit");
        let mapped = StoreError::from_privatebase(edit_err);
        assert!(
            matches!(mapped, StoreError::Link { code: 7807, .. }),
            "expected E7807 for Edit on branded viewer, got {mapped:?}"
        );

        // Arxiph SendService & RequestService with default `link_base: None` must inherit the
        // branded viewer URL cleanly without triggering E7824.
        struct DevicesReachBackend {
            pb: Arc<privatebase::PrivateBase>,
        }

        #[async_trait::async_trait]
        impl VdShareLinkBackend for DevicesReachBackend {
            async fn create_vd_stored_link(
                &self,
                target: LinkTarget,
                options: LinkOptions,
            ) -> Result<privatebase::ShareLink, StoreError> {
                assert_eq!(
                    options.link_base, None,
                    "SendService must pass link_base: None so Private Base branded viewer applies"
                );
                assert_eq!(
                    options.reach,
                    LinkReach::Devices,
                    "default SendService::create must use LinkReach::Devices"
                );
                self.pb
                    .share_link_with(target, options)
                    .await
                    .map_err(StoreError::from_privatebase)
            }

            async fn resolve_vd_stored_link(
                &self,
                url: &str,
                options: privatebase::OpenLinkOptions,
            ) -> Result<privatebase::OpenedLink, StoreError> {
                self.pb
                    .open_link_with(url, options)
                    .await
                    .map_err(StoreError::from_privatebase)
            }

            async fn revoke_vd_stored_link(
                &self,
                id_or_url: &str,
                options: privatebase::RevokeLinkOptions,
            ) -> Result<privatebase::RevokeLinkReport, StoreError> {
                self.pb
                    .revoke_link_with(id_or_url, options)
                    .await
                    .map_err(StoreError::from_privatebase)
            }
        }

        let devices_backend: Arc<dyn VdShareLinkBackend> = Arc::new(DevicesReachBackend {
            pb: Arc::clone(vault.privatebase()),
        });
        let created_send = SendService::with_backend(&vault, devices_backend)
            .create(
                CreateSendRequest {
                    name: "Branded Service Send".to_owned(),
                    kind: SendKind::Text,
                    source_item_id: None,
                    text: Some(SecretString::from("branded-send-secret")),
                    username: None,
                    password: None,
                    notes: None,
                    file_name: None,
                    file_mime: None,
                    file_bytes: None,
                    hide_sender: false,
                    expires: Expiry::Default,
                    password_mode: LinkPassword::None,
                    max_opens: None,
                    link_base: None,
                    available_offline: false,
                },
                1_767_052_800_000,
            )
            .await
            .expect("SendService::create must inherit branded viewer config without E7824");
        assert!(
            created_send
                .url
                .expose_secret()
                .starts_with(&expected_prefix),
            "expected SendService URL prefix {expected_prefix}"
        );

        let created_request = RequestService::new(&vault)
            .create(
                CreateDataRequest {
                    title: "Branded Service Request".to_owned(),
                    message: Some("Provide token".to_owned()),
                    requester_label: Some("Arxiph Ops".to_owned()),
                    fields: vec![RequestFieldSpec {
                        name: "token".to_owned(),
                        label: "Token".to_owned(),
                        kind: RequestFieldKindDto::Secret,
                        required: true,
                    }],
                    target_folder_id: None,
                    expires: Expiry::Default,
                    password_mode: LinkPassword::None,
                    max_submissions: 1,
                    auto_revoke_on_fulfilled: false,
                    link_base: None,
                },
                1_767_052_800_000,
            )
            .await
            .expect("RequestService::create must inherit branded viewer config without E7824");
        assert!(
            created_request
                .url
                .expose_secret()
                .starts_with(&expected_prefix),
            "expected RequestService URL prefix {expected_prefix}"
        );
    }
}
