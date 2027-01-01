// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Public, client-safe Private Base project identifiers and environment variable names
//! shared across all Arxiph crates (including `wasm32` and mobile FFI).
//!
//! Never place secret keys here. Only the public publishable key (`pb_pub_*`) and public
//! project identifiers belong in client code.

/// Canonical production Private Base project ID (hex) for Arxiph.
pub const DEFAULT_PRIVATEBASE_APP_ID: &str = "16b298ce987a15b1100107555f7a8ca2";

/// Canonical production Private Base project ID as 16 raw bytes.
pub const DEFAULT_PRIVATEBASE_APP_ID_BYTES: [u8; 16] = [
    0x16, 0xb2, 0x98, 0xce, 0x98, 0x7a, 0x15, 0xb1, 0x10, 0x01, 0x07, 0x55, 0x5f, 0x7a, 0x8c, 0xa2,
];

/// Canonical production Private Base publishable key for Arxiph (public, client-safe).
pub const DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY: &str =
    "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e";

/// Canonical Private Base region for Arxiph production.
pub const DEFAULT_PRIVATEBASE_REGION: &str = "eu-central";

/// Canonical Private Base production relay (wire v6, TLS on port 7443).
///
/// Production relays reject legacy hellos and plaintext `tcp://` links; without an explicit
/// relay the client has no relay path at all (LAN only).
pub const DEFAULT_PRIVATEBASE_RELAY_URL: &str = "tls://relay-0.fra1.relay.privatebase.io:7443";

/// Canonical Private Base deployment environment for Arxiph.
pub const DEFAULT_PRIVATEBASE_ENVIRONMENT: &str = "production";

/// Canonical default Send and Request link hostname for Arxiph (`https://link.arxiph.com`).
///
/// `arxiph.com` is the separate marketing website; all Send and Request links resolve through
/// `link.arxiph.com` unless explicitly overridden in config or via [`ENV_LINK_HOST`] for tests.
pub const DEFAULT_LINK_HOST: &str = "link.arxiph.com";

/// Canonical default Send and Request link origin for Arxiph.
pub const DEFAULT_LINK_ORIGIN: &str = "https://link.arxiph.com";

/// Canonical default Send and Request link viewer base URL for Arxiph (`https://link.arxiph.com/s/`).
pub const DEFAULT_LINK_BASE_URL: &str = "https://link.arxiph.com/s/";

/// Arxiph's registered Private Base branded-viewer signing key ID (64 lowercase hex).
///
/// Pinned in every Send and Request link as `https://<link host>/s/b/<app_id>/<key_id>/`, so the
/// stock viewer renders only the branded release this key signed. Public metadata: the private
/// half lives only on the release Mac (`share-kit/README.md`).
pub const DEFAULT_VIEWER_KEY_ID: &str =
    "1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259";

/// Environment variable overriding [`DEFAULT_LINK_HOST`] (bare hostname, e.g. `staging.example.test`).
pub const ENV_LINK_HOST: &str = "ARXIPH_LINK_HOST";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_APP_ID`].
pub const ENV_PRIVATEBASE_APP_ID: &str = "ARXIPH_PRIVATEBASE_APP_ID";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`].
pub const ENV_PRIVATEBASE_PUBLISHABLE_KEY: &str = "ARXIPH_PRIVATEBASE_PUBLISHABLE_KEY";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_REGION`].
pub const ENV_PRIVATEBASE_REGION: &str = "ARXIPH_PRIVATEBASE_REGION";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_ENVIRONMENT`].
pub const ENV_PRIVATEBASE_ENVIRONMENT: &str = "ARXIPH_PRIVATEBASE_ENVIRONMENT";

/// Environment variable overriding the Private Base relay endpoint URL.
pub const ENV_PRIVATEBASE_RELAY_URL: &str = "ARXIPH_PRIVATEBASE_RELAY_URL";

/// Environment variable overriding the Private Base Virtual Device endpoint address.
pub const ENV_PRIVATEBASE_VD_ADDR: &str = "ARXIPH_PRIVATEBASE_VD_ADDR";

/// DNS zone suffix of Private Base's hosted relay pods (`relay-<n>.<region>.relay.privatebase.io`).
const HOSTED_RELAY_ZONE_SUFFIX: &str = ".relay.privatebase.io";

/// Browser WebSocket URL of the hosted Private Base relay pod behind a native relay endpoint.
///
/// Private Base embeds a relay hint in a share link only when `LinkConfig.relay_ws_url` is set:
/// the engine never derives it from the native `tls://` sync relay, and without it a link made
/// with no Virtual Device is served over LAN only (`LinkAvailability::SameNetworkOnly`, plain
/// `http://<lan-ip>:47474/` URL). Each hosted relay pod `relay-<n>.<zone>:7443` exposes its
/// browser listener at `wss://ws-<n>.<zone>/relay` (Private Base
/// `deploy/kustomize/base/relay/statefulset.yaml`, `PRIVATEBASE_RELAY_WS_PUBLIC_URL`). The
/// browser must reach the same pod the sharer's device subscribes on, so only that exact pairing
/// is derived; any other endpoint returns `None` (set `PRIVATEBASE_RELAY_WS_URL` for those).
#[must_use]
pub fn hosted_relay_ws_url(relay_endpoint: &str) -> Option<String> {
    let trimmed = relay_endpoint.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "tls" | "privatebase+tls"
    ) {
        return None;
    }
    let host = rest.trim_end_matches('/');
    let host = host.rsplit_once(':').map_or(host, |(h, _port)| h);
    let host = host.to_ascii_lowercase();
    let zone_start = host.find('.')?;
    let (pod, zone) = host.split_at(zone_start);
    let index = pod.strip_prefix("relay-")?;
    if index.is_empty()
        || !index.bytes().all(|b| b.is_ascii_digit())
        || !zone.ends_with(HOSTED_RELAY_ZONE_SUFFIX)
        || !zone[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(format!("wss://ws-{index}{zone}/relay"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_relay_maps_to_its_browser_websocket_pod() {
        assert_eq!(
            hosted_relay_ws_url(DEFAULT_PRIVATEBASE_RELAY_URL).as_deref(),
            Some("wss://ws-0.fra1.relay.privatebase.io/relay")
        );
        assert_eq!(
            hosted_relay_ws_url(" privatebase+tls://Relay-12.NYC3.relay.privatebase.io:7443/ ")
                .as_deref(),
            Some("wss://ws-12.nyc3.relay.privatebase.io/relay")
        );
    }

    #[test]
    fn non_hosted_or_plaintext_relays_have_no_derived_websocket() {
        for raw in [
            "",
            "tcp://relay-0.fra1.relay.privatebase.io:7443",
            "https://relay-0.fra1.relay.privatebase.io",
            "tls://relay.example.com:7443",
            "tls://relay-0.example.com:7443",
            "tls://relay-x.fra1.relay.privatebase.io:7443",
            "tls://relay-0.relay.privatebase.io.evil.test:7443",
            "tls://127.0.0.1:7443",
        ] {
            assert_eq!(hosted_relay_ws_url(raw), None, "{raw}");
        }
    }
}
