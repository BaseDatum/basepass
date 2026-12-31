// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-app loopback-only Streamable HTTP MCP server (`arxiph-mcp` + `agent-seat::mcp`) managed by
//! the desktop app while the vault is unlocked.
//!
//! Security invariants:
//! - Strictly loopback-only (`127.0.0.1`, `::1`, `localhost`): non-loopback addresses are rejected
//!   both in UI validation and inside `arxiph_mcp::server::serve_http`.
//! - Bearer token (`pbseat_<43 base64url chars>`) is backed by the OS keystore (honoring
//!   `ARXIPH_KEYSTORE=memory` and `throwaway:<path>` in tests) and never written in plaintext to
//!   `settings.json` or logged.
//! - Starts automatically on vault unlock when enabled for that vault and stops immediately on
//!   vault lock or app shutdown.
//! - Secret disclosure remains strictly fail-closed (`DenyAllApprover` unless explicitly approved).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use agent_seat::mcp::{
    ListFilesInput, ListFilesOutput, ListTablesOutput, ProposalStatusInput, ProposalStatusOutput,
    QueryInput, QueryOutput, ReadFileInput, ReadFileOutput, ReadRowsInput, ReadRowsOutput,
    RowBaseClock, RowWithBase, ScopeSummary, ScopedColumnInfo, ScopedTableInfo, SeatBackend,
    SeatBearerToken, SeatGrantSnapshot, SeatHttpConfig, SeatLimitsView, SeatStatusOutput,
    SeatTokenVerifier, SeatToolError, ToolReceiptRecord, WithdrawProposalInput,
    WithdrawProposalOutput, validate_token_syntax,
};
use arxiph_agent::scope::VAULT_ITEMS_TABLE;
use arxiph_crypto::secret::{SecretString, secret_string};
use arxiph_mcp::handler::ArxiphMcpHandler;
use arxiph_mcp::server::{ArxiphMcpServer, serve_http};
use arxiph_platform::unlock::{KeystoreSelection, keystore_selection_from_env};
use arxiph_store::{ArxiphVault, ItemFilter, VaultStore};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::sync_engine::{InMemoryKeystore, Keystore};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::desktop_state::DesktopEvent;
use crate::worker::{WorkerEvent, WorkerInbox};

/// Default loopback bind host for the in-app HTTP MCP server.
pub const DEFAULT_MCP_HTTP_HOST: &str = "127.0.0.1";

/// Default loopback bind port for the in-app HTTP MCP server (`0` selects an ephemeral free port).
pub const DEFAULT_MCP_HTTP_PORT: u16 = 7460;

/// Keystore service namespace for desktop MCP bearer tokens.
const MCP_BEARER_KEYSTORE_SERVICE: &str = "com.arxiph.mcp.bearer";

/// Stable deterministic grant identifier used by the desktop in-app HTTP MCP listener.
const DESKTOP_MCP_GRANT_ID: [u8; 16] = *b"arxiph-local-mcp";

/// Process-local in-memory keystore shared across lock/unlock cycles when `ARXIPH_KEYSTORE=memory`.
fn memory_keystore() -> Arc<InMemoryKeystore> {
    static MEM: OnceLock<Arc<InMemoryKeystore>> = OnceLock::new();
    Arc::clone(MEM.get_or_init(|| Arc::new(InMemoryKeystore::new())))
}

/// Resolve the active [`Keystore`] for MCP bearer token storage honoring `ARXIPH_KEYSTORE`.
fn resolve_mcp_token_keystore() -> Result<Arc<dyn Keystore>, String> {
    match keystore_selection_from_env() {
        KeystoreSelection::Memory => Ok(memory_keystore()),
        KeystoreSelection::ThrowawayFile(path) => {
            #[cfg(target_os = "macos")]
            {
                Ok(Arc::new(
                    arxiph_platform::unlock::ThrowawayFileKeystore::new(
                        MCP_BEARER_KEYSTORE_SERVICE,
                        path,
                    ),
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                Ok(memory_keystore())
            }
        }
        KeystoreSelection::OsDefault => privatebase::sync_engine::default_os_keystore()
            .map(|ks| Arc::new(ks) as Arc<dyn Keystore>)
            .map_err(|err| format!("OS keystore unavailable for MCP bearer token: {err}")),
    }
}

/// Derive a stable, non-secret per-vault keystore slot identifier for the MCP bearer token.
#[must_use]
pub fn mcp_token_keystore_slot(vault_key: &str) -> String {
    let digest =
        arxiph_crypto::keyed_domain_digest("arxiph.v1.mcp-bearer-token.slot", vault_key.as_bytes());
    let mut hex_prefix = String::with_capacity(32);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_prefix, "{byte:02x}");
    }
    format!("{MCP_BEARER_KEYSTORE_SERVICE}.v1.{hex_prefix}")
}

/// Derive a stable per-vault settings key from a vault database path (canonicalized when possible).
#[must_use]
pub fn vault_settings_key(vault_path: &Path) -> String {
    let canonical = std::fs::canonicalize(vault_path).unwrap_or_else(|_| vault_path.to_path_buf());
    canonical.to_string_lossy().into_owned()
}

/// Load (or create) the per-vault `pbseat_...` bearer token from the OS keystore.
///
/// When `rotate` is `true`, deletes any prior token slot first so a fresh 256-bit CSPRNG token is
/// generated and stored. Never logs the raw token.
pub fn load_or_create_bearer_token(
    vault_key: &str,
    rotate: bool,
) -> Result<(SecretString, SeatTokenVerifier), String> {
    let ks = resolve_mcp_token_keystore()?;
    load_or_create_bearer_token_in(ks.as_ref(), vault_key, rotate)
}

/// Keystore-injectable core of [`load_or_create_bearer_token`] for hermetic tests.
pub fn load_or_create_bearer_token_in(
    keystore: &dyn Keystore,
    vault_key: &str,
    rotate: bool,
) -> Result<(SecretString, SeatTokenVerifier), String> {
    let slot = mcp_token_keystore_slot(vault_key);
    if rotate {
        keystore
            .delete_key(&slot)
            .map_err(|err| format!("failed to rotate MCP bearer token in keystore: {err}"))?;
    }
    let key = keystore
        .get_or_create_key(&slot)
        .map_err(|err| format!("failed to access MCP bearer token in keystore: {err}"))?;
    let mut raw_token =
        Zeroizing::new(format!("pbseat_{}", URL_SAFE_NO_PAD.encode(key.as_bytes())));
    if !validate_token_syntax(raw_token.as_str()) {
        return Err("derived MCP bearer token failed pbseat syntax validation".to_owned());
    }
    let (bearer, verifier) = SeatBearerToken::from_raw(DESKTOP_MCP_GRANT_ID, raw_token.as_str())
        .map_err(|err| format!("failed to build MCP bearer token verifier: {err}"))?;
    drop(bearer);
    let secret = secret_string(std::mem::take(&mut *raw_token));
    Ok((secret, verifier))
}

/// Validate a user-entered loopback bind host and port string.
///
/// Accepts ONLY `127.0.0.1`, `::1`, or `localhost` (which resolves to `127.0.0.1`). Any non-loopback
/// IP or hostname is rejected with a clear user-facing error message. Port `0` is allowed and means
/// "pick any free loopback port".
pub fn validate_mcp_bind_input(host: &str, port_str: &str) -> Result<SocketAddr, String> {
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return Err(
            "Address is required. Use a loopback address: 127.0.0.1, ::1, or localhost.".to_owned(),
        );
    }

    let ip: IpAddr = if trimmed_host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else if let Ok(parsed) = trimmed_host.parse::<IpAddr>() {
        if !parsed.is_loopback() {
            return Err(format!(
                "Address '{trimmed_host}' is not loopback. Only 127.0.0.1, ::1, or localhost is allowed."
            ));
        }
        parsed
    } else {
        // Strip optional `[::1]` IPv6 bracket notation.
        let unbracketed = trimmed_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'));
        if let Some(inner) = unbracketed
            && let Ok(parsed) = inner.parse::<Ipv6Addr>()
            && parsed.is_loopback()
        {
            IpAddr::V6(parsed)
        } else {
            return Err(format!(
                "Address '{trimmed_host}' is not loopback. Only 127.0.0.1, ::1, or localhost is allowed."
            ));
        }
    };

    let trimmed_port = port_str.trim();
    if trimmed_port.is_empty() {
        return Err("Port is required (0 picks any free port, default 7460).".to_owned());
    }
    let port = trimmed_port.parse::<u16>().map_err(|_| {
        format!("Port '{trimmed_port}' is invalid. Enter a number between 0 and 65535 (0 = auto).")
    })?;

    Ok(SocketAddr::new(ip, port))
}

/// Mask a `pbseat_...` bearer token for UI display without exposing the secret body.
#[must_use]
pub fn mask_bearer_token(token: &str) -> String {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return "Not generated".to_owned();
    }
    let suffix: String = trimmed
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if trimmed.starts_with("pbseat_") {
        format!("pbseat_••••••••••••{suffix}")
    } else {
        format!("••••••••••••{suffix}")
    }
}

/// Render a ready-to-paste MCP client JSON configuration snippet containing the loopback HTTP URL
/// and `Authorization: Bearer <token>` header.
#[must_use]
pub fn render_mcp_client_config_json(endpoint_url: &str, bearer_token: &str) -> String {
    let cfg = json!({
        "mcpServers": {
            "arxiph": {
                "url": endpoint_url,
                "headers": {
                    "Authorization": format!("Bearer {bearer_token}")
                }
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_default()
}

/// Running handle for the desktop app's loopback HTTP MCP server.
pub struct DesktopMcpServerHandle {
    server: Option<ArxiphMcpServer>,
    bound_addr: SocketAddr,
    endpoint_url: String,
}

impl DesktopMcpServerHandle {
    /// Start the loopback HTTP MCP server backed by `vault` and `verifier`.
    pub async fn start(
        bind_addr: SocketAddr,
        vault: Arc<ArxiphVault>,
        vault_name: String,
        verifier: SeatTokenVerifier,
        inbox: WorkerInbox,
    ) -> Result<Self, String> {
        if !bind_addr.ip().is_loopback() {
            return Err(format!(
                "Refused non-loopback bind address {bind_addr}: only loopback is permitted."
            ));
        }

        let backend = Arc::new(DesktopVaultSeatBackend::new(Arc::clone(&vault), vault_name));
        let handler = ArxiphMcpHandler::builder(backend)
            .with_vault(vault)
            .with_access_mode(arxiph_agent::SeatAccessMode::UseOnly)
            .build();

        let http_config = SeatHttpConfig {
            bind_addr,
            allow_non_loopback: false,
            ..SeatHttpConfig::default()
        };

        let server = serve_http(handler, verifier, http_config)
            .await
            .map_err(|err| format_mcp_bind_error(bind_addr, &err))?;

        let bound_addr = server.local_addr().unwrap_or(bind_addr);
        let endpoint_url = server
            .endpoint_url()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("http://{bound_addr}/mcp"));

        tracing::info!(%bound_addr, %endpoint_url, "Local HTTP MCP server listening");
        inbox.push(WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
            running: true,
            bound_addr: Some(bound_addr.to_string()),
            endpoint_url: Some(endpoint_url.clone()),
            last_error: None,
        }));

        Ok(Self {
            server: Some(server),
            bound_addr,
            endpoint_url,
        })
    }

    /// Return the actual bound loopback socket address (useful when port `0` was requested).
    #[must_use]
    pub const fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Return the full loopback Streamable HTTP URL (e.g. `http://127.0.0.1:7460/mcp`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Gracefully stop the HTTP listener and notify the UI thread.
    pub async fn stop(mut self, inbox: &WorkerInbox) {
        if let Some(server) = self.server.take() {
            let addr = self.bound_addr;
            if let Err(err) = server.shutdown().await {
                tracing::warn!(%addr, error = %err, "Local HTTP MCP server shutdown returned error");
            } else {
                tracing::info!(%addr, "Local HTTP MCP server stopped");
            }
        }
        inbox.push(WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
            running: false,
            bound_addr: None,
            endpoint_url: None,
            last_error: None,
        }));
    }
}

fn format_mcp_bind_error(bind_addr: SocketAddr, err: &arxiph_mcp::McpError) -> String {
    match err {
        arxiph_mcp::McpError::Io(io_err) if io_err.kind() == std::io::ErrorKind::AddrInUse => {
            format!(
                "Port {} on {} is already in use. Choose another port or use 0 to pick any free port.",
                bind_addr.port(),
                bind_addr.ip()
            )
        }
        arxiph_mcp::McpError::Io(io_err)
            if io_err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            format!(
                "Permission denied binding {}. Choose an unprivileged port (>= 1024) or 0.",
                bind_addr
            )
        }
        other => format!("Failed to start Local MCP server on {bind_addr}: {other}"),
    }
}

/// Read-only metadata-only [`SeatBackend`] backed directly by the live unlocked [`ArxiphVault`].
///
/// Exposes item names and non-secret metadata only; raw secret values are NEVER returned by
/// `read_rows` / `query` / `list_tables`.
struct DesktopVaultSeatBackend {
    vault: Arc<ArxiphVault>,
    vault_name: String,
}

impl DesktopVaultSeatBackend {
    fn new(vault: Arc<ArxiphVault>, vault_name: String) -> Self {
        Self { vault, vault_name }
    }
}

#[async_trait]
impl SeatBackend for DesktopVaultSeatBackend {
    fn grant_snapshot(&self) -> SeatGrantSnapshot {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        SeatGrantSnapshot {
            grant_id: DESKTOP_MCP_GRANT_ID,
            capabilities: 0b0000_0001, // Read metadata capability only
            expires_at_unix_secs: now.saturating_add(86_400),
            now_unix_secs: now,
            revoked: self.vault.is_locked(),
            limits: SeatLimitsView {
                max_rows_per_read: 200,
                max_reads_per_min: 120,
                query_timeout_ms: 5_000,
                max_file_read_bytes: 0,
                max_file_read_bytes_per_day: 0,
                max_proposals_per_hour: 0,
                max_open_proposals: 0,
                max_proposal_ops: 0,
                max_proposal_bytes: 0,
            },
        }
    }

    async fn seat_status(&self) -> Result<SeatStatusOutput, SeatToolError> {
        let snap = self.grant_snapshot();
        let mut grant_id_hex = String::with_capacity(32);
        for byte in snap.grant_id {
            use std::fmt::Write as _;
            let _ = write!(&mut grant_id_hex, "{byte:02x}");
        }
        Ok(SeatStatusOutput {
            grant_id: grant_id_hex,
            capabilities: vec!["read".to_owned()],
            expires_at_unix_secs: snap.expires_at_unix_secs,
            scopes: vec![ScopeSummary {
                share_id: "desktop-local".to_owned(),
                kind: "table".to_owned(),
                database: Some(self.vault_name.clone()),
                tables: vec![VAULT_ITEMS_TABLE.to_owned()],
                path: None,
            }],
            limits: snap.limits,
            open_proposals: 0,
            last_applied_unix_secs: None,
        })
    }

    async fn list_tables(&self) -> Result<ListTablesOutput, SeatToolError> {
        Ok(ListTablesOutput {
            tables: vec![ScopedTableInfo {
                share_id: "desktop-local".to_owned(),
                database: self.vault_name.clone(),
                table: VAULT_ITEMS_TABLE.to_owned(),
                columns: vec![
                    ScopedColumnInfo {
                        name: "id".to_owned(),
                        declared_type: "TEXT".to_owned(),
                        merge_rule: "lww".to_owned(),
                        primary_key: true,
                    },
                    ScopedColumnInfo {
                        name: "title".to_owned(),
                        declared_type: "TEXT".to_owned(),
                        merge_rule: "lww".to_owned(),
                        primary_key: false,
                    },
                    ScopedColumnInfo {
                        name: "item_type".to_owned(),
                        declared_type: "TEXT".to_owned(),
                        merge_rule: "lww".to_owned(),
                        primary_key: false,
                    },
                ],
                row_predicate: None,
                proposals_allowed: false,
            }],
        })
    }

    async fn list_files(&self, _input: ListFilesInput) -> Result<ListFilesOutput, SeatToolError> {
        Ok(ListFilesOutput {
            entries: Vec::new(),
            next_cursor: None,
        })
    }

    async fn read_rows(&self, input: ReadRowsInput) -> Result<ReadRowsOutput, SeatToolError> {
        if self.vault.is_locked() {
            return Err(SeatToolError::new(
                8504,
                "AGENT_VAULT_LOCKED",
                "vault is locked",
            ));
        }
        if input.table != VAULT_ITEMS_TABLE {
            return Err(SeatToolError::new(
                8507,
                "AGENT_SCOPE_VIOLATION",
                format!("table '{}' is outside desktop MCP scope", input.table),
            ));
        }
        let limit = input.limit.unwrap_or(100).min(200) as usize;
        let summaries = self
            .vault
            .list_items(&ItemFilter::default())
            .await
            .map_err(|err| SeatToolError::new(8599, "AGENT_BACKEND_ERROR", err.to_string()))?;
        let truncated = summaries.len() > limit;
        let rows = summaries
            .into_iter()
            .take(limit)
            .map(|item| {
                let mut values = Map::new();
                values.insert("id".to_owned(), Value::String(item.id.to_string()));
                values.insert("title".to_owned(), Value::String(item.title));
                values.insert(
                    "item_type".to_owned(),
                    Value::String(format!("{:?}", item.item_type)),
                );
                if let Some(sub) = item.subtitle {
                    values.insert("subtitle".to_owned(), Value::String(sub));
                }
                RowWithBase {
                    values,
                    base: RowBaseClock {
                        causal_length: item.updated_at_ms,
                        columns: std::collections::BTreeMap::new(),
                    },
                }
            })
            .collect();
        Ok(ReadRowsOutput {
            table: input.table,
            rows,
            next_cursor: None,
            truncated,
        })
    }

    async fn query(&self, _input: QueryInput) -> Result<QueryOutput, SeatToolError> {
        Err(SeatToolError::query_rejected(
            "raw SQL queries are disabled on desktop Local MCP; use arxiph_list_scoped_items",
        ))
    }

    async fn read_file(&self, _input: ReadFileInput) -> Result<ReadFileOutput, SeatToolError> {
        Err(SeatToolError::new(
            8506,
            "AGENT_CAPABILITY_MISSING",
            "file reads are disabled on desktop Local MCP",
        ))
    }

    async fn propose(
        &self,
        _input: agent_seat::mcp::ProposeInput,
    ) -> Result<agent_seat::mcp::ProposeOutput, SeatToolError> {
        Err(SeatToolError::new(
            8506,
            "AGENT_CAPABILITY_MISSING",
            "proposals require a dedicated agent seat grant",
        ))
    }

    async fn proposal_status(
        &self,
        _input: ProposalStatusInput,
    ) -> Result<ProposalStatusOutput, SeatToolError> {
        Err(SeatToolError::new(
            8506,
            "AGENT_CAPABILITY_MISSING",
            "proposals require a dedicated agent seat grant",
        ))
    }

    async fn withdraw_proposal(
        &self,
        _input: WithdrawProposalInput,
    ) -> Result<WithdrawProposalOutput, SeatToolError> {
        Err(SeatToolError::new(
            8506,
            "AGENT_CAPABILITY_MISSING",
            "proposals require a dedicated agent seat grant",
        ))
    }

    async fn record_read_receipt(&self, _receipt: ToolReceiptRecord) -> Result<(), SeatToolError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arxiph_crypto::secret::ExposeSecret;

    #[test]
    fn bind_validator_accepts_loopback_and_rejects_non_loopback() {
        assert_eq!(
            validate_mcp_bind_input("127.0.0.1", "7460").expect("ipv4 loopback"),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7460)
        );
        assert_eq!(
            validate_mcp_bind_input("localhost", "0").expect("localhost port 0"),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        );
        assert_eq!(
            validate_mcp_bind_input("::1", "7460").expect("ipv6 loopback"),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7460)
        );
        assert_eq!(
            validate_mcp_bind_input("[::1]", "7460").expect("bracketed ipv6 loopback"),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7460)
        );

        for bad_host in [
            "0.0.0.0",
            "::",
            "192.168.1.10",
            "10.0.0.5",
            "example.com",
            "",
        ] {
            let err = validate_mcp_bind_input(bad_host, "7460")
                .expect_err(&format!("must reject {bad_host}"));
            assert!(
                err.to_ascii_lowercase().contains("loopback"),
                "error for '{bad_host}' should explain loopback rule: {err}"
            );
        }

        for bad_port in ["", "-1", "70000", "abc"] {
            assert!(
                validate_mcp_bind_input("127.0.0.1", bad_port).is_err(),
                "must reject invalid port '{bad_port}'"
            );
        }
    }

    #[test]
    fn bearer_token_loads_masks_and_rotates_in_memory_keystore() {
        let ks = InMemoryKeystore::new();
        let (tok1, _v1) =
            load_or_create_bearer_token_in(&ks, "/tmp/vault-a.db", false).expect("create token");
        let (tok1_again, _v1b) =
            load_or_create_bearer_token_in(&ks, "/tmp/vault-a.db", false).expect("reload token");
        assert_eq!(tok1.expose_secret(), tok1_again.expose_secret());
        assert!(validate_token_syntax(tok1.expose_secret()));

        let masked = mask_bearer_token(tok1.expose_secret());
        assert!(masked.starts_with("pbseat_•"));
        assert!(!masked.contains(tok1.expose_secret()));

        let (tok2, _v2) =
            load_or_create_bearer_token_in(&ks, "/tmp/vault-a.db", true).expect("rotate token");
        assert_ne!(tok1.expose_secret(), tok2.expose_secret());
        assert!(validate_token_syntax(tok2.expose_secret()));

        let cfg_json =
            render_mcp_client_config_json("http://127.0.0.1:7460/mcp", tok2.expose_secret());
        let parsed: Value = serde_json::from_str(&cfg_json).expect("valid config JSON");
        assert_eq!(
            parsed["mcpServers"]["arxiph"]["url"].as_str(),
            Some("http://127.0.0.1:7460/mcp")
        );
        assert_eq!(
            parsed["mcpServers"]["arxiph"]["headers"]["Authorization"].as_str(),
            Some(format!("Bearer {}", tok2.expose_secret()).as_str())
        );
    }
}
