// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Test signer (throwaway minisign + ML-DSA-65 keys) and a loopback HTTP mock server.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arxiph_update::download::hex;
use arxiph_update::manifest::{HybridSignature, Manifest, PlatformAsset, SignedManifest};
use arxiph_update::verify::{MANIFEST_CONTEXT, PAYLOAD_CONTEXT, TrustedKeys};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ml_dsa::{Keypair as _, MlDsa65, Seed, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub struct Signer {
    minisign: minisign::KeyPair,
    mldsa: SigningKey<MlDsa65>,
}

impl Signer {
    pub fn new(seed_byte: u8) -> Self {
        let minisign =
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                .expect("minisign keypair");
        let seed = Seed::try_from([seed_byte; 32].as_slice()).expect("seed");
        Self {
            minisign,
            mldsa: SigningKey::<MlDsa65>::from_seed(&seed),
        }
    }

    pub fn keys(&self) -> TrustedKeys {
        let pk = self.minisign.pk.to_box().expect("pk box").into_string();
        let ml = B64.encode(self.mldsa.verifying_key().encode().as_slice());
        TrustedKeys::from_parts(&pk, &ml).expect("keys")
    }

    pub fn minisign(&self, data: &[u8]) -> String {
        minisign::sign(
            Some(&self.minisign.pk),
            &self.minisign.sk,
            data,
            Some("test"),
            None,
        )
        .expect("minisign")
        .into_string()
    }

    pub fn mldsa(&self, context: &[u8], message: &[u8]) -> String {
        let sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(message, context)
            .expect("ml-dsa");
        B64.encode(sig.encode().as_slice())
    }

    pub fn asset(&self, name: &str, url: &str, payload: &[u8]) -> PlatformAsset {
        let sha512 = Sha512::digest(payload);
        PlatformAsset {
            name: name.to_owned(),
            url: url.to_owned(),
            size: payload.len() as u64,
            sha256: hex(&Sha256::digest(payload)),
            sha512: hex(&sha512),
            signature: HybridSignature {
                minisign: self.minisign(payload),
                ml_dsa_65: self.mldsa(PAYLOAD_CONTEXT, &sha512),
            },
        }
    }

    pub fn envelope(&self, manifest: &Manifest) -> SignedManifest {
        let json = serde_json::to_string(manifest).expect("manifest json");
        SignedManifest {
            schema: arxiph_update::manifest::SCHEMA,
            signatures: HybridSignature {
                minisign: self.minisign(json.as_bytes()),
                ml_dsa_65: self.mldsa(MANIFEST_CONTEXT, json.as_bytes()),
            },
            manifest: json,
        }
    }

    pub fn latest_json(&self, manifest: &Manifest) -> Vec<u8> {
        serde_json::to_vec(&self.envelope(manifest)).expect("envelope json")
    }
}

pub fn manifest(version: &str, platforms: Vec<(&str, PlatformAsset)>) -> Manifest {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Manifest {
        product: "arxiph".to_owned(),
        version: version.to_owned(),
        tag: format!("v{version}"),
        pub_date: arxiph_update::manifest::format_rfc3339_utc(now),
        expires_at: arxiph_update::manifest::format_rfc3339_utc(
            now + arxiph_update::manifest::DEFAULT_MANIFEST_TTL_SECS,
        ),
        notes_url: "https://example.invalid/notes".to_owned(),
        platforms: platforms
            .into_iter()
            .map(|(k, a)| (k.to_owned(), a))
            .collect(),
    }
}

/// How the mock answers one path.
#[derive(Clone)]
pub enum Route {
    Body(Vec<u8>),
    Status(u16),
    /// Headers announcing the full length, `sent` bytes of body, then silence.
    Stall {
        body: Vec<u8>,
        sent: usize,
    },
    /// `Status(503)` for the first `n` requests, then the body.
    FailFirst {
        n: usize,
        body: Vec<u8>,
    },
}

pub struct MockServer {
    pub base: String,
    routes: Arc<Mutex<HashMap<String, Route>>>,
    pub hits: Arc<AtomicUsize>,
}

impl MockServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let routes: Arc<Mutex<HashMap<String, Route>>> = Arc::default();
        let hits = Arc::new(AtomicUsize::new(0));
        let (r, h) = (Arc::clone(&routes), Arc::clone(&hits));
        let per_path: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (r, h, per_path) = (Arc::clone(&r), Arc::clone(&h), Arc::clone(&per_path));
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let line = String::from_utf8_lossy(&req);
                    let path = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let count = {
                        let mut pp = per_path.lock().unwrap();
                        let c = pp.entry(path.clone()).or_insert(0);
                        *c += 1;
                        *c
                    };
                    let route = r.lock().unwrap().get(&path).cloned();
                    let respond = |status: u16, len: usize| {
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                        )
                    };
                    match route {
                        None => {
                            let _ = sock.write_all(respond(404, 0).as_bytes()).await;
                        }
                        Some(Route::Status(s)) => {
                            let _ = sock.write_all(respond(s, 0).as_bytes()).await;
                        }
                        Some(Route::Body(body)) => {
                            let _ = sock.write_all(respond(200, body.len()).as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        }
                        Some(Route::FailFirst { n, body }) => {
                            if count <= n {
                                let _ = sock.write_all(respond(503, 0).as_bytes()).await;
                            } else {
                                let _ = sock.write_all(respond(200, body.len()).as_bytes()).await;
                                let _ = sock.write_all(&body).await;
                            }
                        }
                        Some(Route::Stall { body, sent }) => {
                            let _ = sock.write_all(respond(200, body.len()).as_bytes()).await;
                            let _ = sock.write_all(&body[..sent]).await;
                            let _ = sock.flush().await;
                            tokio::time::sleep(Duration::from_secs(600)).await;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        Self { base, routes, hits }
    }

    pub fn route(&self, path: &str, route: Route) {
        self.routes.lock().unwrap().insert(path.to_owned(), route);
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
}
