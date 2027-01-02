// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! HTTP: the manifest fetch and the streamed, verified payload download.
//!
//! The payload streams to a temp file while being hashed (SHA-256, SHA-512, and minisign's
//! BLAKE2b pre-hash); nothing is buffered whole in memory. Every request has a connect timeout
//! and every read an idle timeout, so a stalled transfer fails instead of hanging; transient
//! failures (network errors, stalls, 5xx/429) are retried with backoff. The file only counts as
//! downloaded once size, both digests and both signatures match the signed manifest.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256, Sha512};
use tokio::io::AsyncWriteExt;

use crate::UpdateError;
use crate::manifest::{MAX_MANIFEST_BYTES, PlatformAsset, is_loopback_http};
use crate::verify::{PAYLOAD_CONTEXT, TrustedKeys, decode_minisig};

/// Timeouts, retries and limits for update HTTP traffic.
#[derive(Clone, Debug)]
pub struct DownloadPolicy {
    /// TCP + TLS connect budget per attempt.
    pub connect_timeout: Duration,
    /// Longest gap between two received chunks (and until response headers) before the
    /// transfer counts as stalled.
    pub idle_timeout: Duration,
    /// Attempts per request, including the first.
    pub attempts: u32,
    /// Delay before retry `n` is `backoff * n`.
    pub backoff: Duration,
    /// Upper bound on a payload.
    pub max_payload: u64,
}

impl Default for DownloadPolicy {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(30),
            attempts: 3,
            backoff: Duration::from_secs(3),
            max_payload: 1 << 30,
        }
    }
}

/// Build the update HTTP client: rustls (hybrid ML-KEM key exchange preferred), webpki roots,
/// connect + per-read timeouts. `https_only` is relaxed only for loopback test servers.
pub fn build_client(
    policy: &DownloadPolicy,
    https_only: bool,
) -> Result<reqwest::Client, UpdateError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| UpdateError::Network(format!("TLS configuration: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .user_agent(concat!("arxiph-updater/", env!("CARGO_PKG_VERSION")))
        .tls_backend_preconfigured(tls)
        .https_only(https_only)
        .connect_timeout(policy.connect_timeout)
        .read_timeout(policy.idle_timeout)
        .build()
        .map_err(|err| UpdateError::Network(format!("HTTP client: {err}")))
}

/// Whether a URL may be fetched over plain HTTP (loopback only).
#[must_use]
pub fn allows_plain_http(url: &str) -> bool {
    is_loopback_http(url)
}

/// GET a small document (the manifest) with retries, bounded by [`MAX_MANIFEST_BYTES`].
pub async fn fetch_manifest(
    client: &reqwest::Client,
    url: &str,
    policy: &DownloadPolicy,
) -> Result<Vec<u8>, UpdateError> {
    retry(policy, "manifest", || fetch_small(client, url, policy)).await
}

async fn fetch_small(
    client: &reqwest::Client,
    url: &str,
    policy: &DownloadPolicy,
) -> Result<Vec<u8>, UpdateError> {
    let mut resp = send(client, url, policy).await?;
    let mut body = Vec::new();
    while let Some(chunk) = next_chunk(&mut resp, policy).await? {
        if body.len() + chunk.len() > MAX_MANIFEST_BYTES {
            return Err(UpdateError::Manifest(format!(
                "latest.json exceeds {MAX_MANIFEST_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Download `asset` to `dest` (created or truncated), verifying it against the signed manifest
/// entry. `progress(received, total)` is called as bytes land. On error `dest` may hold a
/// partial file; the caller removes it.
pub async fn download_payload(
    client: &reqwest::Client,
    asset: &PlatformAsset,
    keys: &TrustedKeys,
    dest: &Path,
    policy: &DownloadPolicy,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<(), UpdateError> {
    if asset.size > policy.max_payload {
        return Err(UpdateError::Integrity(format!(
            "payload is {} bytes (limit {})",
            asset.size, policy.max_payload
        )));
    }
    let mut attempt = 0;
    loop {
        attempt += 1;
        match download_once(client, asset, keys, dest, policy, progress).await {
            Ok(()) => return Ok(()),
            Err(err) if err.is_transient() && attempt < policy.attempts => {
                tracing::warn!(
                    target: "arxiph_update",
                    attempt,
                    error = %err,
                    url = %asset.url,
                    "update download failed; retrying"
                );
                tokio::time::sleep(policy.backoff * attempt).await;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn download_once(
    client: &reqwest::Client,
    asset: &PlatformAsset,
    keys: &TrustedKeys,
    dest: &Path,
    policy: &DownloadPolicy,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<(), UpdateError> {
    // Parse both signatures before spending bandwidth.
    let minisig = decode_minisig(&asset.signature.minisign)?;
    if asset.signature.ml_dsa_65.trim().is_empty() {
        return Err(UpdateError::Signature(
            "payload is missing its ML-DSA-65 signature".to_owned(),
        ));
    }
    let mut stream_verifier = keys
        .minisign()
        .verify_stream(&minisig)
        .map_err(|err| UpdateError::Signature(format!("minisign signature rejected: {err}")))?;

    let mut resp = send(client, &asset.url, policy).await?;
    if let Some(len) = resp.content_length()
        && len != asset.size
    {
        return Err(UpdateError::Integrity(format!(
            "server reports {len} bytes, manifest says {}",
            asset.size
        )));
    }
    let mut file = tokio::fs::File::create(dest).await?;
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut received: u64 = 0;
    progress(0, asset.size);
    while let Some(chunk) = next_chunk(&mut resp, policy).await? {
        received += chunk.len() as u64;
        if received > asset.size {
            return Err(UpdateError::Integrity(format!(
                "payload is larger than the {} bytes the manifest lists",
                asset.size
            )));
        }
        sha256.update(&chunk);
        sha512.update(&chunk);
        stream_verifier.update(&chunk);
        file.write_all(&chunk).await?;
        progress(received, asset.size);
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);

    if received != asset.size {
        return Err(UpdateError::Network(format!(
            "transfer ended after {received} of {} bytes",
            asset.size
        )));
    }
    let sha256 = hex(&sha256.finalize());
    if sha256 != asset.sha256 {
        return Err(UpdateError::Integrity(format!(
            "SHA-256 mismatch: got {sha256}, manifest says {}",
            asset.sha256
        )));
    }
    let sha512 = sha512.finalize();
    if hex(&sha512) != asset.sha512 {
        return Err(UpdateError::Integrity("SHA-512 mismatch".to_owned()));
    }
    stream_verifier.finalize().map_err(|err| {
        UpdateError::Signature(format!("payload minisign signature rejected: {err}"))
    })?;
    keys.verify_mldsa(PAYLOAD_CONTEXT, &sha512, &asset.signature.ml_dsa_65)?;
    Ok(())
}

/// Verify a local payload file against its manifest entry exactly as a download is verified
/// (size, SHA-256, SHA-512, minisign, ML-DSA-65). Used by the release tool's self-check.
pub fn verify_payload_file(
    path: &Path,
    asset: &PlatformAsset,
    keys: &TrustedKeys,
) -> Result<(), UpdateError> {
    use std::io::Read as _;
    let minisig = decode_minisig(&asset.signature.minisign)?;
    let mut stream_verifier = keys
        .minisign()
        .verify_stream(&minisig)
        .map_err(|err| UpdateError::Signature(format!("minisign signature rejected: {err}")))?;
    let mut file = std::fs::File::open(path)?;
    let (mut sha256, mut sha512) = (Sha256::new(), Sha512::new());
    let mut size = 0u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        sha256.update(&buf[..n]);
        sha512.update(&buf[..n]);
        stream_verifier.update(&buf[..n]);
    }
    if size != asset.size {
        return Err(UpdateError::Integrity(format!(
            "{} is {size} bytes, manifest says {}",
            path.display(),
            asset.size
        )));
    }
    if hex(&sha256.finalize()) != asset.sha256 {
        return Err(UpdateError::Integrity("SHA-256 mismatch".to_owned()));
    }
    let sha512 = sha512.finalize();
    if hex(&sha512) != asset.sha512 {
        return Err(UpdateError::Integrity("SHA-512 mismatch".to_owned()));
    }
    stream_verifier.finalize().map_err(|err| {
        UpdateError::Signature(format!("payload minisign signature rejected: {err}"))
    })?;
    keys.verify_mldsa(PAYLOAD_CONTEXT, &sha512, &asset.signature.ml_dsa_65)
}

async fn send(
    client: &reqwest::Client,
    url: &str,
    policy: &DownloadPolicy,
) -> Result<reqwest::Response, UpdateError> {
    let resp = tokio::time::timeout(
        policy.connect_timeout + policy.idle_timeout,
        client.get(url).send(),
    )
    .await
    .map_err(|_| UpdateError::Stalled(format!("no response from {url}")))?
    .map_err(|err| classify(&err))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(UpdateError::Http {
            status: status.as_u16(),
            url: url.to_owned(),
        });
    }
    Ok(resp)
}

async fn next_chunk(
    resp: &mut reqwest::Response,
    policy: &DownloadPolicy,
) -> Result<Option<bytes::Bytes>, UpdateError> {
    match tokio::time::timeout(policy.idle_timeout, resp.chunk()).await {
        Err(_) => Err(UpdateError::Stalled(format!(
            "no data for {} s",
            policy.idle_timeout.as_secs()
        ))),
        Ok(Err(err)) => Err(classify(&err)),
        Ok(Ok(chunk)) => Ok(chunk),
    }
}

fn classify(err: &reqwest::Error) -> UpdateError {
    if err.is_timeout() {
        UpdateError::Stalled(err.to_string())
    } else {
        UpdateError::Network(err.to_string())
    }
}

async fn retry<T, F, Fut>(policy: &DownloadPolicy, what: &str, mut op: F) -> Result<T, UpdateError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, UpdateError>>,
{
    let mut attempt = 0;
    loop {
        attempt += 1;
        match op().await {
            Ok(v) => return Ok(v),
            Err(err) if err.is_transient() && attempt < policy.attempts => {
                tracing::warn!(target: "arxiph_update", attempt, error = %err, "{what} fetch failed; retrying");
                tokio::time::sleep(policy.backoff * attempt).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}
