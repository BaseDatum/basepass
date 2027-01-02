// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hardened SSRF-resistant link validator and [`link_core::LinkFetch`] / [`link_core::LinkIntakePost`]
//! transport for untrusted and contact-delivered Send and Request links.
//!
//! Enforces fail-closed validation on every link opened by Arxiph:
//! - Outer URL and embedded `Store` / `CountedStore` hints must be `https://` with no embedded
//!   credentials and no local, internal, private, loopback, link-local, or metadata host/IP.
//! - Embedded `Relay` hints must be `wss://` with the same host/IP restrictions and post-DNS
//!   public-IP verification before connecting.
//! - Embedded `Lan` hints are never dialed over plaintext HTTP; links carrying loopback,
//!   link-local, metadata, unspecified, or multicast `Lan` hints — or carrying no valid public
//!   `Relay`/`Store` hints — fail closed immediately.
//! - Outbound HTTP uses a preconfigured PQ-first TLS 1.3 `reqwest::Client` with
//!   `https_only(true)`, `redirect::Policy::none()`, `referer(false)`, explicit 3xx rejection,
//!   and a custom DNS resolver ([`PublicIpOnlyResolver`]) that rejects any non-public resolved
//!   IP address before connecting.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_core::link_url::{
    is_forbidden_hostname, is_forbidden_lan_hint_ip, validate_https_url, validate_resolved_ips,
    validate_wss_url,
};
use link_core::{
    CollectAnswerV1, CollectClient, CollectManifestV1, LinkError, LinkFetch, LinkHint,
    LinkIntakePost, LinkRequestEnvelope, LinkResponse, decode_link_response, decode_link_url,
    encode_link_request,
};
use privatebase::sync_engine::http_tls::{HttpTlsPolicy, reqwest_client_builder};
use privatebase::sync_engine::links::fetch_native::NativeLinkFetch;
use privatebase::sync_engine::links::open::open_link_with_fetch;
use privatebase::sync_engine::links::types::map_link_error;
use privatebase::{OpenLinkOptions, OpenedLink, RequestSubmissionId, RequestSubmitReceipt};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::StoreError;

const MSG_REQUEST_UNREACHABLE: &str =
    "This request link could not be reached. Ask the sender to check the link or open the app.";

/// Validate an untrusted or contact-delivered Share/Request link URL before any network I/O or
/// external browser launch.
///
/// Fails closed unless:
/// 1. The outer URL is a valid public `https://` URL.
/// 2. The `#1...` fragment decodes cleanly and every known hint parses without trailing bytes.
/// 3. No `Lan` hint targets loopback, link-local, metadata, unspecified, or multicast addresses.
/// 4. Every `Relay` hint is a valid public `wss://` URL and every `Store`/`CountedStore` hint is
///    a valid public `https://` URL.
/// 5. At least one valid public `Relay`, `Store`, or `CountedStore` hint is present (`Lan`-only
///    links are refused).
pub fn validate_untrusted_link_url(url: &str) -> Result<(), StoreError> {
    let trimmed = url.trim();
    validate_https_url(trimmed).map_err(|err| StoreError::Validation(err.message().to_owned()))?;

    let fragment =
        decode_link_url(trimmed).map_err(|err| StoreError::Validation(err.to_string()))?;

    let mut safe_hints = 0usize;
    for raw in &fragment.hints {
        let hint = LinkHint::from_raw(raw).map_err(|_| {
            StoreError::Validation("Link contains a malformed transport hint.".to_owned())
        })?;
        match hint {
            LinkHint::Lan(addr) => {
                if is_forbidden_lan_hint_ip(addr.ip()) {
                    return Err(StoreError::Validation(
                        "Link contains a forbidden loopback, link-local, or metadata LAN hint."
                            .to_owned(),
                    ));
                }
                // Private RFC 1918 LAN hints emitted by default senders alongside a public relay
                // are never dialed by `SafeLinkFetch` and do not count as a safe hint on their own.
            }
            LinkHint::Relay(relay) => {
                validate_wss_url(&relay.ws_url)
                    .map_err(|err| StoreError::Validation(err.message().to_owned()))?;
                safe_hints += 1;
            }
            LinkHint::Store(store) | LinkHint::CountedStore(store) => {
                validate_https_url(&store.base_url)
                    .map_err(|err| StoreError::Validation(err.message().to_owned()))?;
                safe_hints += 1;
            }
            LinkHint::Unknown { .. } => {}
        }
    }

    if safe_hints == 0 {
        return Err(StoreError::Validation(
            "Link does not contain any valid public HTTPS or WSS transport hints.".to_owned(),
        ));
    }

    Ok(())
}

/// Custom `reqwest` DNS resolver that refuses forbidden hostnames and any non-public resolved IP,
/// pinning the validated `SocketAddr`s directly into the outbound HTTP connection.
#[derive(Debug, Clone, Copy, Default)]
struct PublicIpOnlyResolver;

impl Resolve for PublicIpOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_and_validate_host(&host, 0)
                .await
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Resolve `host:port` through the OS resolver and fail closed unless every returned IP address
/// is globally routable.
pub(crate) async fn resolve_and_validate_host(
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, LinkError> {
    if is_forbidden_hostname(host) {
        return Err(LinkError::Transport(
            "Link host is local, internal, or invalid.".to_owned(),
        ));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| LinkError::Transport(format!("DNS resolution failed for link host: {err}")))?
        .collect();
    let ips: Vec<IpAddr> = resolved.iter().map(SocketAddr::ip).collect();
    validate_resolved_ips(&ips).map_err(|err| LinkError::Transport(err.message().to_owned()))?;
    Ok(resolved)
}

fn validate_store_path(path: &str) -> Result<&str, LinkError> {
    if path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains("://")
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(LinkError::Transport(
            "Link store request path is invalid.".to_owned(),
        ));
    }
    Ok(path.trim_start_matches('/'))
}

/// SSRF-hardened native fetcher for untrusted Share and Request links.
///
/// Never dials `LinkHint::Lan`, rejects plaintext `http://` and `ws://`, refuses all HTTP 3xx
/// redirects, enforces post-DNS public-IP validation on every outbound connection, and disables
/// `Referer` headers.
pub struct SafeLinkFetch {
    http: reqwest::Client,
    relay_fetch: NativeLinkFetch,
    timeout: Duration,
}

impl fmt::Debug for SafeLinkFetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeLinkFetch")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl SafeLinkFetch {
    /// Construct a new [`SafeLinkFetch`] bounded by `timeout` per network operation.
    pub fn new(timeout: Duration) -> Result<Self, LinkError> {
        privatebase::sync_engine::ensure_crypto_provider();
        let http = reqwest_client_builder(HttpTlsPolicy::ThirdPartyPqFirstTls13)
            .map_err(|err| {
                LinkError::Transport(format!("failed to configure safe link HTTP TLS: {err}"))
            })?
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .timeout(timeout)
            .dns_resolver(PublicIpOnlyResolver)
            .build()
            .map_err(|err| {
                LinkError::Transport(format!("failed to build safe link HTTP client: {err}"))
            })?;
        let relay_fetch = NativeLinkFetch::new(timeout)?;
        Ok(Self {
            http,
            relay_fetch,
            timeout,
        })
    }
}

#[async_trait::async_trait]
impl LinkFetch for SafeLinkFetch {
    async fn device_request(
        &self,
        hints: &[LinkHint],
        envelope: &LinkRequestEnvelope,
    ) -> Result<LinkResponse, LinkError> {
        let mut last_err: Option<LinkError> = None;

        for hint in hints {
            let LinkHint::Relay(relay_hint) = hint else {
                // Never dial LinkHint::Lan or non-relay hints over plaintext HTTP.
                continue;
            };

            let endpoint = match validate_wss_url(&relay_hint.ws_url) {
                Ok(ep) => ep,
                Err(err) => {
                    last_err = Some(LinkError::Transport(err.message().to_owned()));
                    continue;
                }
            };

            if endpoint.literal_ip.is_none()
                && let Err(err) = resolve_and_validate_host(&endpoint.host, endpoint.port).await
            {
                last_err = Some(err);
                continue;
            }

            // Delegate only this single validated wss:// relay hint to NativeLinkFetch, whose
            // tokio-tungstenite WebSocket client uses webpki-roots TLS and does not follow
            // HTTP redirects.
            match self
                .relay_fetch
                .device_request(std::slice::from_ref(hint), envelope)
                .await
            {
                Ok(response) => return Ok(response),
                Err(LinkError::Transport(msg)) => {
                    last_err = Some(LinkError::Transport(msg));
                }
                Err(err) => return Err(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            LinkError::Transport("No valid public relay hints answered for this link.".to_owned())
        }))
    }

    async fn store_get(&self, base_url: &str, path: &str) -> Result<Option<Vec<u8>>, LinkError> {
        validate_https_url(base_url)
            .map_err(|err| LinkError::Transport(err.message().to_owned()))?;
        let rel = validate_store_path(path)?;
        let base = base_url.trim().trim_end_matches('/');
        let url = format!("{base}/{rel}");

        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| LinkError::Transport(format!("store GET failed: {err}")))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(LinkError::Transport(format!(
                "refused HTTP redirect ({}) while fetching link store object",
                status.as_u16()
            )));
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != reqwest::StatusCode::OK {
            return Err(LinkError::Transport(format!(
                "store returned HTTP {}",
                status.as_u16()
            )));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|err| LinkError::Transport(format!("store response read failed: {err}")))?;
        Ok(Some(bytes.to_vec()))
    }

    async fn store_request(
        &self,
        base_url: &str,
        envelope: &LinkRequestEnvelope,
    ) -> Result<LinkResponse, LinkError> {
        validate_https_url(base_url)
            .map_err(|err| LinkError::Transport(err.message().to_owned()))?;
        let url = base_url.trim().trim_end_matches('/');
        let body = encode_link_request(envelope);

        let resp = self
            .http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|err| LinkError::Transport(format!("counted store POST failed: {err}")))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(LinkError::Transport(format!(
                "refused HTTP redirect ({}) from counted link store",
                status.as_u16()
            )));
        }
        if status != reqwest::StatusCode::OK {
            return Err(LinkError::Transport(format!(
                "counted store returned HTTP {}",
                status.as_u16()
            )));
        }

        let bytes = resp.bytes().await.map_err(|err| {
            LinkError::Transport(format!("counted store response read failed: {err}"))
        })?;
        decode_link_response(&bytes)
    }

    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

#[async_trait::async_trait]
impl LinkIntakePost for SafeLinkFetch {
    async fn store_post(
        &self,
        base_url: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), LinkError> {
        validate_https_url(base_url)
            .map_err(|err| LinkError::Transport(err.message().to_owned()))?;
        let rel = validate_store_path(path)?;
        let base = base_url.trim().trim_end_matches('/');
        let url = format!("{base}/{rel}");

        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest::header::CACHE_CONTROL, "no-store")
            .body(body)
            .send()
            .await
            .map_err(|err| LinkError::Transport(format!("store POST failed: {err}")))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(LinkError::Transport(format!(
                "refused HTTP redirect ({}) from intake store",
                status.as_u16()
            )));
        }

        let bytes = resp.bytes().await.map_err(|err| {
            LinkError::Transport(format!("store POST response read failed: {err}"))
        })?;
        Ok((status.as_u16(), bytes.to_vec()))
    }
}

/// Validate and open an untrusted Send / Share link URL using [`SafeLinkFetch`].
pub async fn open_untrusted_link_with(
    url: &str,
    options: OpenLinkOptions,
) -> Result<OpenedLink, StoreError> {
    open_untrusted_link_with_mapper(url, options, StoreError::from_privatebase).await
}

/// Validate and open an untrusted Send / Share link URL using [`SafeLinkFetch`], mapping
/// [`privatebase::Error`] through `map_pb_err` (used by `PrivateBaseVdShareLinkBackend` to
/// preserve `E6012` -> `StoreError::SendPlanRequired`).
pub(crate) async fn open_untrusted_link_with_mapper(
    url: &str,
    options: OpenLinkOptions,
    map_pb_err: fn(privatebase::Error) -> StoreError,
) -> Result<OpenedLink, StoreError> {
    let trimmed = url.trim();
    validate_untrusted_link_url(trimmed)?;
    let fetch =
        SafeLinkFetch::new(options.timeout).map_err(|err| map_pb_err(map_link_error(err)))?;
    open_link_with_fetch(fetch, trimmed, &options)
        .await
        .map_err(map_pb_err)
}

/// Validate and open an untrusted Request link URL using `CollectClient<SafeLinkFetch>`.
pub(crate) async fn open_untrusted_request_link(
    url: &str,
    options: &OpenLinkOptions,
) -> Result<(CollectClient<SafeLinkFetch>, CollectManifestV1), StoreError> {
    let trimmed = url.trim();
    validate_untrusted_link_url(trimmed)?;
    let fetch = SafeLinkFetch::new(options.timeout)
        .map_err(|err| StoreError::from_privatebase(map_link_error(err)))?;
    let mut client = CollectClient::new(fetch, trimmed, options.password.as_deref())
        .map_err(|err| StoreError::from_privatebase(map_link_error(err)))?;
    let manifest = tokio::time::timeout(options.timeout, client.open())
        .await
        .map_err(|_| {
            StoreError::from_privatebase(privatebase::Error::LinkUnreachable(
                MSG_REQUEST_UNREACHABLE.to_owned(),
            ))
        })?
        .map_err(|err| StoreError::from_privatebase(map_link_error(err)))?
        .clone();
    Ok((client, manifest))
}

/// Seal and submit answers through an already-opened `CollectClient<SafeLinkFetch>`.
pub(crate) async fn submit_untrusted_request_link(
    client: &mut CollectClient<SafeLinkFetch>,
    answers: Vec<CollectAnswerV1>,
    timeout: Duration,
) -> Result<RequestSubmitReceipt, StoreError> {
    let receipt = tokio::time::timeout(timeout, client.submit(answers))
        .await
        .map_err(|_| {
            StoreError::from_privatebase(privatebase::Error::LinkUnreachable(
                MSG_REQUEST_UNREACHABLE.to_owned(),
            ))
        })?
        .map_err(|err| StoreError::from_privatebase(map_link_error(err)))?;
    Ok(RequestSubmitReceipt {
        submission_id: RequestSubmissionId(receipt.submission_id).to_public(),
        submissions_left: receipt.submissions_left,
    })
}
