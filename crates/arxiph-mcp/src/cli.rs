// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Command-line interface and lifecycle runner for the `arxiph-mcp` binary (Seam W3-S6).
//!
//! Supported modes:
//! - `arxiph-mcp --pair-ipc [--ipc-credentials <PATH>]`
//! - `arxiph-mcp --seat-dir <PATH> --print-public-key`
//! - `arxiph-mcp --seat-dir <PATH> --claim <INVITE_URL>`
//! - `arxiph-mcp --seat-dir <PATH> --accept-welcome`
//! - `arxiph-mcp --seat-dir <PATH> --transport stdio`
//! - `arxiph-mcp --seat-dir <PATH> --transport http --bind 127.0.0.1:7460 --token-env ARXIPH_MCP_TOKEN`
//!
//! Strictly fail-closed: there is no auto-approve flag, non-loopback HTTP binds are
//! unconditionally refused, and HTTP bearer tokens are accepted ONLY via environment
//! variable (`--token-env`) with validated `pbseat_...` syntax.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use agent_seat::mcp::{
    DEFAULT_HTTP_BIND_ADDR, DEFAULT_HTTP_ENDPOINT_PATH, SeatBearerToken, SeatHttpConfig,
    ensure_loopback_bind, validate_token_syntax,
};
use arxiph_agent::{ArxiphAgentRuntime, SeatAccessMode, SeatKeystoreMode, SeatOptions};
use arxiph_ipc::ClientCredentials;
use arxiph_platform::ipc::{
    IpcConnection, MCP_PAIRING_FILENAME, PairedCredentialFile, default_client_credentials_path,
    default_ipc_endpoint, pair_client_over_connection,
};
use clap::{Parser, ValueEnum};
use rmcp::model::ProtocolVersion;
use zeroize::Zeroizing;

use crate::approval::{IpcOwnerApprover, load_ipc_credentials};
use crate::error::McpError;
use crate::handler::ArxiphMcpHandler;
use crate::server::{serve_http, serve_stdio};
use crate::tools::ARXIPH_MCP_SERVER_NAME;

/// Default environment variable holding the `pbseat_...` bearer token for loopback HTTP mode.
pub const DEFAULT_TOKEN_ENV_VAR: &str = "ARXIPH_MCP_TOKEN";

/// Canonical filename for X-Wing desktop IPC pairing credentials (`mcp-pairing.json`).
pub const DEFAULT_IPC_PAIRING_FILENAME: &str = MCP_PAIRING_FILENAME;

/// Default human-readable client label shown in the desktop IPC pairing confirmation modal.
pub const DEFAULT_MCP_IPC_CLIENT_LABEL: &str = "Arxiph MCP Server (arxiph-mcp)";

/// Honest notice explaining current upstream Private Base `agent-seat` cross-process limitation.
const CROSS_PROCESS_SEAT_NOTE: &str = "arxiph-mcp: note — cross-process AgentSeat persistence (`AgentSeat::open`) is not available yet upstream in Private Base `agent-seat`. Claiming and serving in a single process works; re-opening a previously claimed seat in a new process will be enabled once upstream lands.";

/// Supported per-seat secret access mode CLI values for `arxiph-mcp`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum AccessModeArg {
    /// Default: refuse raw secret values and guide the agent to Arxiph's local proxy or SSH agent.
    #[default]
    #[value(name = "use-only", alias = "use_only")]
    UseOnly,
    /// Allow requesting single-field disclosure (still gated by vault grant policy and owner approval).
    #[value(name = "reveal")]
    Reveal,
}

impl From<AccessModeArg> for SeatAccessMode {
    fn from(arg: AccessModeArg) -> Self {
        match arg {
            AccessModeArg::UseOnly => Self::UseOnly,
            AccessModeArg::Reveal => Self::Reveal,
        }
    }
}

/// Supported MCP transport modes for `arxiph-mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportArg {
    /// Process stdin/stdout JSON-RPC transport (local process boundary).
    Stdio,
    /// Loopback-only Streamable HTTP transport with `pbseat_...` Bearer-only auth.
    Http,
}

/// Command-line arguments for `arxiph-mcp`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "arxiph-mcp",
    version,
    about = "Built-in Arxiph MCP server powered by Private Base agent-seat and rmcp"
)]
pub struct McpCli {
    /// Directory storing the agent seat keystore and local state (required unless running `--pair-ipc` alone).
    #[arg(long)]
    pub seat_dir: Option<PathBuf>,

    /// Pair `arxiph-mcp` with the running Arxiph desktop app over post-quantum X-Wing IPC and
    /// persist credentials to the canonical OS pairing path (or `--ipc-credentials`).
    #[arg(long)]
    pub pair_ipc: bool,

    /// Create or load this seat's post-quantum hybrid identity and print its `pbseatpk1_...` public key.
    #[arg(long)]
    pub print_public_key: bool,

    /// Claim a single-use `privatebase://agent/v1/...` invite URL and print the 6-digit safety code.
    #[arg(long, value_name = "INVITE_URL")]
    pub claim: Option<String>,

    /// Fetch and install the confirmed welcome bundle for a pending seat claim.
    #[arg(long)]
    pub accept_welcome: bool,

    /// MCP transport to serve (`stdio` or loopback `http`).
    #[arg(long, value_enum)]
    pub transport: Option<TransportArg>,

    /// Loopback socket address for Streamable HTTP mode (non-loopback is always refused).
    #[arg(long, default_value_t = DEFAULT_HTTP_BIND_ADDR)]
    pub bind: SocketAddr,

    /// HTTP route path for Streamable HTTP mode.
    #[arg(long, default_value = DEFAULT_HTTP_ENDPOINT_PATH)]
    pub endpoint_path: String,

    /// Environment variable name supplying the `pbseat_...` bearer token for HTTP mode.
    /// Raw tokens are never accepted on the command line and no insecure default exists.
    #[arg(long, default_value = DEFAULT_TOKEN_ENV_VAR, value_name = "ENV_VAR")]
    pub token_env: String,

    /// Optional human-readable label for this seat in approval prompts and audit logs.
    #[arg(long)]
    pub seat_label: Option<String>,

    /// Secret access mode for this seat (`use-only` default; `reveal` requires a Reveal seat grant
    /// and explicit owner approval).
    #[arg(long, value_enum, default_value_t = AccessModeArg::UseOnly)]
    pub access_mode: AccessModeArg,

    /// Optional path to X-Wing desktop IPC pairing credentials JSON (`mcp-pairing.json`).
    /// Defaults to the canonical OS path (`default_client_credentials_path("mcp-pairing.json")`).
    /// When absent or unreachable, secret disclosure remains strictly fail-closed.
    #[arg(long, alias = "ipc-pairing")]
    pub ipc_credentials: Option<PathBuf>,
}

impl McpCli {
    /// Determine the effective transport mode to serve, if any.
    ///
    /// When no lifecycle-only flag (`--pair-ipc`, `--print-public-key`, `--claim`,
    /// `--accept-welcome`) is specified and `--transport` is omitted, defaults to
    /// [`TransportArg::Stdio`].
    #[must_use]
    pub const fn effective_transport(&self) -> Option<TransportArg> {
        if let Some(t) = self.transport {
            return Some(t);
        }
        if self.pair_ipc || self.print_public_key || self.claim.is_some() || self.accept_welcome {
            None
        } else {
            Some(TransportArg::Stdio)
        }
    }
}

/// Resolve the X-Wing desktop IPC pairing credentials path for `arxiph-mcp`.
///
/// Uses an explicit `--ipc-credentials` / `--ipc-pairing` override when provided, or the
/// canonical OS path (`default_client_credentials_path(MCP_PAIRING_FILENAME)`).
pub fn resolve_ipc_credentials_path(explicit: Option<&Path>) -> Result<PathBuf, McpError> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(McpError::InvalidConfiguration(
                "--ipc-credentials path must not be empty".to_owned(),
            ));
        }
        return Ok(path.to_path_buf());
    }
    default_client_credentials_path(MCP_PAIRING_FILENAME).map_err(McpError::IpcTransport)
}

/// Run the interactive post-quantum X-Wing desktop IPC pairing ceremony and save credentials
/// atomically (`0600` on Unix) to `creds_path`.
pub async fn pair_mcp_with_desktop_ipc(
    creds_path: &Path,
    client_label: Option<&str>,
) -> Result<ClientCredentials, McpError> {
    let endpoint = default_ipc_endpoint().map_err(McpError::IpcTransport)?;
    let mut conn = IpcConnection::connect(&endpoint)
        .await
        .map_err(McpError::IpcTransport)?;
    let label = client_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MCP_IPC_CLIENT_LABEL)
        .to_owned();
    let creds = pair_client_over_connection(&mut conn, label, |code| {
        eprintln!(
            "{ARXIPH_MCP_SERVER_NAME}: confirm pairing code {} in Arxiph desktop...",
            code.formatted()
        );
    })
    .await
    .map_err(McpError::IpcTransport)?;
    PairedCredentialFile::new(creds_path)
        .save(&creds)
        .map_err(McpError::IpcTransport)?;
    Ok(creds)
}

/// Validate and load a `pbseat_...` bearer token from the environment variable `env_var_name`.
///
/// Uses a custom lookup closure for hermetic testing without mutating global process state.
/// Never echoes or logs the raw token value.
pub fn resolve_http_bearer_token_with<F>(
    env_var_name: &str,
    mut lookup: F,
) -> Result<Zeroizing<String>, McpError>
where
    F: FnMut(&str) -> Option<String>,
{
    let name = env_var_name.trim();
    if name.is_empty() {
        return Err(McpError::InvalidConfiguration(
            "--token-env must name a non-empty environment variable".to_owned(),
        ));
    }

    let raw = lookup(name).ok_or_else(|| {
        McpError::InvalidConfiguration(format!(
            "HTTP mode requires a pbseat_... bearer token in environment variable '{name}'"
        ))
    })?;
    let token = Zeroizing::new(raw.trim().to_owned());
    if token.is_empty() || !validate_token_syntax(token.as_str()) {
        return Err(McpError::InvalidConfiguration(format!(
            "environment variable '{name}' does not contain a valid pbseat_<43 base64url chars> token"
        )));
    }
    Ok(token)
}

/// Parse command-line arguments and run `arxiph-mcp`, returning a process [`ExitCode`].
pub async fn run_from_args() -> ExitCode {
    let cli = McpCli::parse();
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{ARXIPH_MCP_SERVER_NAME}: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Execute `arxiph-mcp` for the parsed [`McpCli`] options.
pub async fn run_cli(cli: McpCli) -> Result<(), McpError> {
    let transport = cli.effective_transport();

    // Fail fast on HTTP security validation before creating seat state or touching I/O.
    let http_token = if transport == Some(TransportArg::Http) {
        ensure_loopback_bind(cli.bind, false)?;
        let token = resolve_http_bearer_token_with(&cli.token_env, |k| std::env::var(k).ok())?;
        Some(token)
    } else {
        None
    };

    if cli.pair_ipc {
        let creds_path = resolve_ipc_credentials_path(cli.ipc_credentials.as_deref())?;
        let creds = pair_mcp_with_desktop_ipc(&creds_path, cli.seat_label.as_deref()).await?;
        println!(
            "Paired {ARXIPH_MCP_SERVER_NAME} with Arxiph desktop IPC (client_id={}, credentials={}).",
            creds.client_id,
            creds_path.display()
        );
        if !cli.print_public_key
            && cli.claim.is_none()
            && !cli.accept_welcome
            && transport.is_none()
        {
            return Ok(());
        }
    }

    let seat_dir = cli.seat_dir.as_ref().ok_or_else(|| {
        McpError::InvalidConfiguration(
            "--seat-dir <PATH> is required unless running `--pair-ipc` alone".to_owned(),
        )
    })?;
    ensure_seat_dir(seat_dir)?;

    let options = SeatOptions {
        data_dir: Some(seat_dir.clone()),
        keystore: SeatKeystoreMode::File(seat_dir.join("keystore")),
        ..SeatOptions::default()
    };
    let runtime = Arc::new(ArxiphAgentRuntime::create(options).await?);

    if cli.print_public_key {
        let pk = runtime.public_key()?;
        write_public_key_marker(seat_dir, &pk)?;
        eprintln!("{CROSS_PROCESS_SEAT_NOTE}");
        println!("{pk}");
        if cli.claim.is_none() && !cli.accept_welcome && transport.is_none() {
            close_runtime(runtime).await;
            return Ok(());
        }
    }

    if let Some(ref invite_url) = cli.claim {
        let claim = runtime.claim_with_safety_code(invite_url.trim()).await?;
        eprintln!("{CROSS_PROCESS_SEAT_NOTE}");
        println!("grant_id={}", hex::encode(claim.grant_id));
        println!("safety_code={}", claim.safety_code);
        println!("expires_at_unix_secs={}", claim.expires_at_unix_secs);
        if !cli.accept_welcome && transport.is_none() {
            close_runtime(runtime).await;
            return Ok(());
        }
    }

    if cli.accept_welcome {
        let installed = runtime.accept_welcome().await?;
        if installed {
            println!("welcome_installed=true");
        } else {
            println!("welcome_installed=false");
            if transport.is_none() {
                close_runtime(runtime).await;
                return Err(McpError::InvalidConfiguration(
                    "welcome bundle has not arrived yet; confirm the safety code on the vault owner device first"
                        .to_owned(),
                ));
            }
        }
        if transport.is_none() {
            close_runtime(runtime).await;
            return Ok(());
        }
    }

    let Some(mode) = transport else {
        close_runtime(runtime).await;
        return Ok(());
    };

    let handler = build_cli_handler(&cli, Arc::clone(&runtime))?;

    match mode {
        TransportArg::Stdio => {
            let server = serve_stdio(handler).await?;
            let shutdown = server.shutdown_token();
            tokio::select! {
                res = server.wait() => {
                    close_runtime(runtime).await;
                    res?;
                }
                _ = tokio::signal::ctrl_c() => {
                    shutdown.cancel();
                    close_runtime(runtime).await;
                }
            }
        }
        TransportArg::Http => {
            let token = http_token.ok_or_else(|| {
                McpError::InvalidConfiguration(
                    "HTTP mode requires a validated bearer token from --token-env".to_owned(),
                )
            })?;
            let grant_id = runtime.status().grant_id.ok_or_else(|| {
                McpError::InvalidConfiguration(
                    "no active claimed seat grant found for HTTP mode; claim and accept welcome first"
                        .to_owned(),
                )
            })?;
            let (bearer, verifier) = SeatBearerToken::from_raw(grant_id, token.as_str())?;
            drop(bearer);
            drop(token);

            let http_config = SeatHttpConfig {
                bind_addr: cli.bind,
                allow_non_loopback: false,
                endpoint_path: cli.endpoint_path.clone(),
                ..SeatHttpConfig::default()
            };
            let server = serve_http(handler, verifier, http_config).await?;
            if let Some(url) = server.endpoint_url() {
                eprintln!(
                    "{ARXIPH_MCP_SERVER_NAME} (mcp {}): listening on {url} (loopback Bearer auth)",
                    ProtocolVersion::LATEST
                );
            }
            let _ = tokio::signal::ctrl_c().await;
            server.shutdown().await?;
            close_runtime(runtime).await;
        }
    }

    Ok(())
}

fn build_cli_handler(
    cli: &McpCli,
    runtime: Arc<ArxiphAgentRuntime>,
) -> Result<ArxiphMcpHandler, McpError> {
    let mut builder = ArxiphMcpHandler::builder_from_runtime(runtime)
        .with_access_mode(SeatAccessMode::from(cli.access_mode));
    if let Some(ref label) = cli.seat_label {
        builder = builder.with_seat_label(label.clone());
    }

    // Attach desktop X-Wing IPC approver if pairing credentials exist at `--ipc-credentials`
    // or the canonical OS path (`default_client_credentials_path(MCP_PAIRING_FILENAME)`).
    // Otherwise remain strictly fail-closed (`DenyAllApprover`) with a clear stderr hint.
    let creds_path = match &cli.ipc_credentials {
        Some(explicit) => Some(resolve_ipc_credentials_path(Some(explicit))?),
        None => match resolve_ipc_credentials_path(None) {
            Ok(canonical) if canonical.is_file() => Some(canonical),
            Ok(canonical) => {
                eprintln!(
                    "{ARXIPH_MCP_SERVER_NAME}: desktop IPC is not paired (expected {}); \
                     secret disclosure is fail-closed. Run `arxiph-mcp --pair-ipc` or \
                     `arx seats pair-mcp` while Arxiph desktop is running.",
                    canonical.display()
                );
                None
            }
            Err(_) => {
                eprintln!(
                    "{ARXIPH_MCP_SERVER_NAME}: desktop IPC pairing path is unavailable on this \
                     platform; secret disclosure is fail-closed."
                );
                None
            }
        },
    };

    if let Some(path) = creds_path {
        let creds = load_ipc_credentials(&path)?;
        let approver = Arc::new(IpcOwnerApprover::with_default_endpoint(Some(creds)));
        builder = builder.with_ipc_approver(approver);
    }

    Ok(builder.build())
}

fn ensure_seat_dir(dir: &Path) -> Result<(), McpError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_public_key_marker(seat_dir: &Path, public_key: &str) -> Result<(), McpError> {
    let path = seat_dir.join("seat-public-key.txt");
    fs::write(&path, format!("{public_key}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn close_runtime(runtime: Arc<ArxiphAgentRuntime>) {
    let _ = runtime.flush_receipts();
    if let Ok(owned) = Arc::try_unwrap(runtime) {
        owned.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_parses_all_contract_cli_modes_and_binary_name() {
        use clap::CommandFactory as _;
        assert_eq!(McpCli::command().get_name(), "arxiph-mcp");

        let pair = McpCli::try_parse_from(["arxiph-mcp", "--pair-ipc"]).expect("parse --pair-ipc");
        assert!(pair.pair_ipc);
        assert!(pair.seat_dir.is_none());
        assert_eq!(pair.effective_transport(), None);

        let pair_alias = McpCli::try_parse_from([
            "arxiph-mcp",
            "--pair-ipc",
            "--ipc-pairing",
            "/tmp/custom-mcp.json",
        ])
        .expect("parse --ipc-pairing alias");
        assert_eq!(
            pair_alias.ipc_credentials,
            Some(PathBuf::from("/tmp/custom-mcp.json"))
        );

        let pk = McpCli::try_parse_from([
            "arxiph-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--print-public-key",
        ])
        .expect("parse --print-public-key");
        assert!(pk.print_public_key);
        assert_eq!(pk.effective_transport(), None);

        let claim = McpCli::try_parse_from([
            "arxiph-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--claim",
            "privatebase://agent/v1/example",
        ])
        .expect("parse --claim");
        assert_eq!(
            claim.claim.as_deref(),
            Some("privatebase://agent/v1/example")
        );
        assert_eq!(claim.effective_transport(), None);

        let welcome =
            McpCli::try_parse_from(["arxiph-mcp", "--seat-dir", "/tmp/seat", "--accept-welcome"])
                .expect("parse --accept-welcome");
        assert!(welcome.accept_welcome);
        assert_eq!(welcome.effective_transport(), None);

        let stdio = McpCli::try_parse_from([
            "arxiph-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--transport",
            "stdio",
        ])
        .expect("parse --transport stdio");
        assert_eq!(stdio.effective_transport(), Some(TransportArg::Stdio));

        let http = McpCli::try_parse_from([
            "arxiph-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--transport",
            "http",
            "--bind",
            "127.0.0.1:7460",
            "--token-env",
            "ARXIPH_MCP_TOKEN",
        ])
        .expect("parse --transport http");
        assert_eq!(http.effective_transport(), Some(TransportArg::Http));
        assert_eq!(http.bind, DEFAULT_HTTP_BIND_ADDR);
        assert_eq!(http.token_env, "ARXIPH_MCP_TOKEN");
    }

    #[test]
    fn resolve_ipc_credentials_path_uses_canonical_mcp_filename_or_override() {
        let explicit =
            resolve_ipc_credentials_path(Some(Path::new("/tmp/my-mcp.json"))).expect("explicit");
        assert_eq!(explicit, PathBuf::from("/tmp/my-mcp.json"));

        let canonical = resolve_ipc_credentials_path(None).expect("canonical path");
        assert_eq!(
            canonical.file_name().and_then(|n| n.to_str()),
            Some(MCP_PAIRING_FILENAME)
        );
    }

    #[test]
    fn clap_rejects_any_auto_approve_flag() {
        for forbidden in [
            "--auto-approve",
            "--auto-approve-scoped-readonly",
            "--allow-non-loopback",
            "--token",
        ] {
            let res = McpCli::try_parse_from(["arxiph-mcp", "--seat-dir", "/tmp/seat", forbidden]);
            assert!(
                res.is_err(),
                "flag '{forbidden}' must NOT exist on arxiph-mcp CLI"
            );
        }
    }

    #[test]
    fn bearer_token_env_resolver_enforces_presence_and_syntax() {
        let missing = resolve_http_bearer_token_with("ARXIPH_MCP_TOKEN", |_| None);
        assert!(matches!(missing, Err(McpError::InvalidConfiguration(_))));

        let malformed = resolve_http_bearer_token_with("ARXIPH_MCP_TOKEN", |_| {
            Some("not_a_valid_seat_token".to_owned())
        });
        assert!(matches!(malformed, Err(McpError::InvalidConfiguration(_))));

        let (generated, _verifier) = SeatBearerToken::generate([0x42; 16]).expect("gen token");
        let valid_raw = generated.expose_secret().to_owned();
        let resolved =
            resolve_http_bearer_token_with("ARXIPH_MCP_TOKEN", |_| Some(valid_raw.clone()))
                .expect("valid pbseat token");
        assert_eq!(resolved.as_str(), valid_raw);
    }

    #[tokio::test]
    async fn run_cli_refuses_non_loopback_http_bind() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cli = McpCli::try_parse_from([
            "arxiph-mcp",
            "--seat-dir",
            tmp.path().to_str().expect("utf8 path"),
            "--transport",
            "http",
            "--bind",
            "0.0.0.0:7460",
            "--token-env",
            "ARXIPH_MCP_TOKEN",
        ])
        .expect("parse");

        let err = run_cli(cli).await.expect_err("non-loopback must fail");
        assert!(matches!(
            err,
            McpError::Auth(agent_seat::mcp::SeatAuthError::NonLoopbackBindRefused { .. })
        ));
    }
}
