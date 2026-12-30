// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hermetic mocked-HTTP tests for the opt-in padded HIBP k-anonymity client.
//!
//! Intentionally does NOT import `sha1` — uses precomputed FIPS 180-4 SHA-1 test vectors so
//! `sha1` usage remains strictly confined to `src/hibp/mod.rs`.

#![forbid(unsafe_code)]
#![cfg(all(feature = "hibp", not(target_arch = "wasm32")))]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use basepass_core::ItemType;
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use basepass_crypto::secret::SecretString;
use basepass_watchtower::hibp::{
    HIBP_ADD_PADDING_HEADER, HIBP_USER_AGENT, HibpCheckResult, HibpClient, HibpConfig,
    pq_tls_key_exchange_preferred,
};
use basepass_watchtower::{IssueSeverity, WatchtowerError, WatchtowerIssueKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// Precomputed FIPS 180-4 SHA-1 vectors (no `sha1` import outside `src/hibp/mod.rs`):
// SHA-1("password") = 5BAA6 + 1E4C9B93F3F0682250B6CF8331B7EE68FD8
const PW_PASSWORD_PREFIX: &str = "5BAA6";
const PW_PASSWORD_SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

// SHA-1("123456") = 7C4A8 + D09CA3762AF61E59520943DC26494F8941B
const PW_123456_PREFIX: &str = "7C4A8";
const PW_123456_SUFFIX: &str = "D09CA3762AF61E59520943DC26494F8941B";

// SHA-1("correct-horse-battery-staple") = DD606 + CD49BBBD06B4C2606FC2449F8FB87975786
const PW_PHRASE_PREFIX: &str = "DD606";
const PW_PHRASE_SUFFIX: &str = "CD49BBBD06B4C2606FC2449F8FB87975786";

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    raw: String,
}

type MockHandler = Arc<dyn Fn(&str) -> (u16, String) + Send + Sync>;

struct MockHibpServer {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockHibpServer {
    async fn start(handler: MockHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let captured_conn = Arc::clone(&captured_bg);
                let handler_conn = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut chunk = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.len() > 16_384 {
                                    return;
                                }
                            }
                        }
                    }

                    let raw = String::from_utf8_lossy(&buf).into_owned();
                    let mut lines = raw.split("\r\n");
                    let request_line = lines.next().unwrap_or_default();
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_owned();
                    let path = parts.next().unwrap_or_default().to_owned();

                    let mut headers = HashMap::new();
                    for line in lines {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }

                    let (status, body) = handler_conn(&path);
                    captured_conn.lock().unwrap().push(CapturedRequest {
                        method,
                        path,
                        headers,
                        raw,
                    });

                    let reason = match status {
                        200 => "OK",
                        429 => "Too Many Requests",
                        503 => "Service Unavailable",
                        _ => "Error",
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\n\
                         Content-Type: text/plain; charset=utf-8\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n\
                         {body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            captured,
            handle,
        }
    }

    fn requests(&self) -> Vec<CapturedRequest> {
        self.captured.lock().unwrap().clone()
    }
}

impl Drop for MockHibpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn login_item(seed: u8, title: &str, password: &str) -> VaultItem {
    let ts = 1_798_588_800_000u64;
    let id = ItemId::new_v7(ts, [seed; 10]);
    let vault = VaultId::new_v7(ts, [9; 10]);
    let meta = ItemMetadata::new(id, vault, ItemType::Login, title, ts);
    let login = LoginItem {
        username: Some("alice".to_owned()),
        password: Some(SecretString::from(password)),
        ..LoginItem::default()
    };
    VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).unwrap()
}

#[tokio::test]
async fn check_password_sends_only_5_char_prefix_sets_add_padding_and_detects_breach() {
    let handler: MockHandler = Arc::new(|path| {
        if path == format!("/range/{PW_PASSWORD_PREFIX}") {
            (
                200,
                format!(
                    "003D68EB55068C33ACE09247EE4C639306B:3\r\n\
                     {PW_PASSWORD_SUFFIX}:3861493\r\n\
                     FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"
                ),
            )
        } else {
            (404, String::new())
        }
    });

    let server = MockHibpServer::start(handler).await;
    let client = HibpClient::new(HibpConfig {
        base_url: server.base_url.clone(),
        ..HibpConfig::default()
    })
    .unwrap();

    let result = client
        .check_password(&SecretString::from("password"))
        .await
        .unwrap();
    assert_eq!(
        result,
        HibpCheckResult {
            breached: true,
            prevalence: 3_861_493,
        }
    );

    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, format!("/range/{PW_PASSWORD_PREFIX}"));
    assert_eq!(
        req.headers
            .get(&HIBP_ADD_PADDING_HEADER.to_ascii_lowercase())
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        req.headers.get("user-agent").map(String::as_str),
        Some(HIBP_USER_AGENT)
    );
    // Neither the plaintext password nor the 35-char suffix may ever appear on the wire.
    assert!(!req.raw.contains("password"));
    assert!(!req.raw.contains(PW_PASSWORD_SUFFIX));
}

#[tokio::test]
async fn check_password_ignores_zero_padded_dummy_hash_match() {
    // Return the EXACT suffix for "correct-horse-battery-staple" with `:0` padding count.
    let handler: MockHandler = Arc::new(|path| {
        if path == format!("/range/{PW_PHRASE_PREFIX}") {
            (
                200,
                format!(
                    "00000000000000000000000000000000001:0\r\n\
                     {PW_PHRASE_SUFFIX}:0\r\n\
                     FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE:12\r\n"
                ),
            )
        } else {
            (404, String::new())
        }
    });

    let server = MockHibpServer::start(handler).await;
    let client = HibpClient::new(HibpConfig {
        base_url: server.base_url.clone(),
        ..HibpConfig::default()
    })
    .unwrap();

    let result = client
        .check_password(&SecretString::from("correct-horse-battery-staple"))
        .await
        .unwrap();
    assert_eq!(
        result,
        HibpCheckResult {
            breached: false,
            prevalence: 0,
        }
    );

    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, format!("/range/{PW_PHRASE_PREFIX}"));
    assert_eq!(
        reqs[0]
            .headers
            .get(&HIBP_ADD_PADDING_HEADER.to_ascii_lowercase())
            .map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn audit_items_deduplicates_prefixes_and_skips_trashed_items() {
    let handler: MockHandler = Arc::new(|path| {
        if path == format!("/range/{PW_PASSWORD_PREFIX}") {
            (200, format!("{PW_PASSWORD_SUFFIX}:1000\r\n"))
        } else if path == format!("/range/{PW_123456_PREFIX}") {
            (200, format!("{PW_123456_SUFFIX}:5000\r\n"))
        } else {
            (200, format!("{PW_PHRASE_SUFFIX}:0\r\n"))
        }
    });

    let server = MockHibpServer::start(handler).await;
    let client = HibpClient::new(HibpConfig {
        base_url: server.base_url.clone(),
        ..HibpConfig::default()
    })
    .unwrap();

    let mut trashed = login_item(4, "Trashed Breached", "correct-horse-battery-staple");
    trashed.metadata.deleted_at_ms = Some(1_798_588_800_000);

    // Items 1 and 2 share "password" -> must trigger ONLY ONE request for prefix 5BAA6.
    // Item 3 uses "123456" -> triggers ONE request for prefix 7C4A8.
    // Item 4 is trashed -> triggers ZERO requests for DD606.
    let items = vec![
        login_item(1, "Site One", "password"),
        login_item(2, "Site Two", "password"),
        login_item(3, "Site Three", "123456"),
        trashed,
    ];

    let findings = client.audit_items(&items).await.unwrap();
    assert_eq!(findings.len(), 3);
    for f in &findings {
        assert_eq!(f.severity, IssueSeverity::Critical);
    }
    assert!(findings.iter().any(|f| {
        f.item_title == "Site One"
            && f.issue == WatchtowerIssueKind::BreachedPassword { prevalence: 1000 }
    }));
    assert!(findings.iter().any(|f| {
        f.item_title == "Site Two"
            && f.issue == WatchtowerIssueKind::BreachedPassword { prevalence: 1000 }
    }));
    assert!(findings.iter().any(|f| {
        f.item_title == "Site Three"
            && f.issue == WatchtowerIssueKind::BreachedPassword { prevalence: 5000 }
    }));

    // Strictly 2 unique prefixes queried (5BAA6 and 7C4A8), never DD606.
    let reqs = server.requests();
    assert_eq!(reqs.len(), 2);
    let mut paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        vec![
            format!("/range/{PW_PASSWORD_PREFIX}"),
            format!("/range/{PW_123456_PREFIX}"),
        ]
    );
}

#[tokio::test]
async fn empty_password_makes_zero_network_calls_and_errors_surface_cleanly() {
    let handler: MockHandler = Arc::new(|path| {
        if path.ends_with(PW_PASSWORD_PREFIX) {
            (429, "rate limited".to_owned())
        } else {
            (200, "CORRUPTED_LINE_WITHOUT_COLON\r\n".to_owned())
        }
    });

    let server = MockHibpServer::start(handler).await;
    let client = HibpClient::new(HibpConfig {
        base_url: server.base_url.clone(),
        ..HibpConfig::default()
    })
    .unwrap();

    // Empty password -> zero requests
    let empty_res = client
        .check_password(&SecretString::from(""))
        .await
        .unwrap();
    assert_eq!(
        empty_res,
        HibpCheckResult {
            breached: false,
            prevalence: 0,
        }
    );
    assert!(server.requests().is_empty());

    // HTTP 429 -> WatchtowerError::Http
    let err_http = client
        .check_password(&SecretString::from("password"))
        .await
        .unwrap_err();
    assert!(matches!(err_http, WatchtowerError::Http(_)));

    // Malformed body -> WatchtowerError::InvalidResponse
    let err_parse = client
        .check_password(&SecretString::from("123456"))
        .await
        .unwrap_err();
    assert!(matches!(err_parse, WatchtowerError::InvalidResponse(_)));
}

#[test]
fn post_quantum_tls_is_active_and_sha1_is_strictly_confined_to_hibp_module() {
    assert!(
        pq_tls_key_exchange_preferred(),
        "rustls aws_lc_rs provider must prefer X25519MLKEM768"
    );

    // Walk `src/` of this crate and assert `sha1` is imported ONLY in `src/hibp/mod.rs`.
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    fn check_dir(root: &Path, dir: &Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                check_dir(root, &path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = path.strip_prefix(root).unwrap();
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
                if rel_norm == "hibp/mod.rs" {
                    continue;
                }
                let content = std::fs::read_to_string(&path).unwrap();
                assert!(
                    !content.contains("use sha1") && !content.contains("sha1::"),
                    "sha1 usage must be confined strictly to src/hibp/mod.rs; found in {rel_norm}"
                );
            }
        }
    }
    check_dir(&src_root, &src_root);
}
