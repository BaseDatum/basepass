// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Command-line interface and lifecycle runner for the `basepass-mcp` binary (Seam W3-S6).
//!
//! Supported modes:
//! - `basepass-mcp --seat-dir <PATH> --print-public-key`
//! - `basepass-mcp --seat-dir <PATH> --claim <INVITE_URL>`
//! - `basepass-mcp --seat-dir <PATH> --accept-welcome`
//! - `basepass-mcp --seat-dir <PATH> --transport stdio`
//! - `basepass-mcp --seat-dir <PATH> --transport http --bind 127.0.0.1:7460 --token-env BASEPASS_MCP_TOKEN`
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
use basepass_agent::{BasePassAgentRuntime, SeatKeystoreMode, SeatOptions};
use clap::{Parser, ValueEnum};
use rmcp::model::ProtocolVersion;
use zeroize::Zeroizing;

use crate::approval::{IpcOwnerApprover, load_ipc_credentials};
use crate::error::McpError;
use crate::handler::BasePassMcpHandler;
use crate::server::{serve_http, serve_stdio};
use crate::tools::BASEPASS_MCP_SERVER_NAME;

/// Default environment variable holding the `pbseat_...` bearer token for loopback HTTP mode.
pub const DEFAULT_TOKEN_ENV_VAR: &str = "BASEPASS_MCP_TOKEN";

/// Default filename under `--seat-dir` storing optional X-Wing desktop IPC pairing credentials.
pub const DEFAULT_IPC_PAIRING_FILENAME: &str = "ipc-pairing.json";

/// Supported MCP transport modes for `basepass-mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportArg {
    /// Process stdin/stdout JSON-RPC transport (local process boundary).
    Stdio,
    /// Loopback-only Streamable HTTP transport with `pbseat_...` Bearer-only auth.
    Http,
}

/// Command-line arguments for `basepass-mcp`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "basepass-mcp",
    version,
    about = "Built-in BasePass MCP server powered by Private Base agent-seat and rmcp"
)]
pub struct McpCli {
    /// Directory storing the agent seat keystore and local state.
    #[arg(long)]
    pub seat_dir: PathBuf,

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

    /// Optional path to X-Wing desktop IPC pairing credentials JSON (`ipc-pairing.json`).
    /// When absent or unreachable, secret disclosure remains strictly fail-closed.
    #[arg(long)]
    pub ipc_credentials: Option<PathBuf>,
}

impl McpCli {
    /// Determine the effective transport mode to serve, if any.
    ///
    /// When no lifecycle-only flag (`--print-public-key`, `--claim`, `--accept-welcome`) is
    /// specified and `--transport` is omitted, defaults to [`TransportArg::Stdio`].
    #[must_use]
    pub const fn effective_transport(&self) -> Option<TransportArg> {
        if let Some(t) = self.transport {
            return Some(t);
        }
        if self.print_public_key || self.claim.is_some() || self.accept_welcome {
            None
        } else {
            Some(TransportArg::Stdio)
        }
    }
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

/// Parse command-line arguments and run `basepass-mcp`, returning a process [`ExitCode`].
pub async fn run_from_args() -> ExitCode {
    let cli = McpCli::parse();
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{BASEPASS_MCP_SERVER_NAME}: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Execute `basepass-mcp` for the parsed [`McpCli`] options.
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

    ensure_seat_dir(&cli.seat_dir)?;

    let options = SeatOptions {
        data_dir: Some(cli.seat_dir.clone()),
        keystore: SeatKeystoreMode::File(cli.seat_dir.join("keystore")),
        ..SeatOptions::default()
    };
    let runtime = Arc::new(BasePassAgentRuntime::create(options).await?);

    if cli.print_public_key {
        let pk = runtime.public_key()?;
        write_public_key_marker(&cli.seat_dir, &pk)?;
        println!("{pk}");
        if cli.claim.is_none() && !cli.accept_welcome && transport.is_none() {
            close_runtime(runtime).await;
            return Ok(());
        }
    }

    if let Some(ref invite_url) = cli.claim {
        let claim = runtime.claim_with_safety_code(invite_url.trim()).await?;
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
                    "{BASEPASS_MCP_SERVER_NAME} (mcp {}): listening on {url} (loopback Bearer auth)",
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
    runtime: Arc<BasePassAgentRuntime>,
) -> Result<BasePassMcpHandler, McpError> {
    let mut builder = BasePassMcpHandler::builder_from_runtime(runtime);
    if let Some(ref label) = cli.seat_label {
        builder = builder.with_seat_label(label.clone());
    }

    // Attach desktop X-Wing IPC approver if pairing credentials exist; otherwise remain
    // strictly fail-closed (`DenyAllApprover`). Never auto-approve.
    let creds_path = match &cli.ipc_credentials {
        Some(explicit) => Some(explicit.clone()),
        None => {
            let default_path = cli.seat_dir.join(DEFAULT_IPC_PAIRING_FILENAME);
            default_path.is_file().then_some(default_path)
        }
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

async fn close_runtime(runtime: Arc<BasePassAgentRuntime>) {
    let _ = runtime.flush_receipts();
    if let Ok(owned) = Arc::try_unwrap(runtime) {
        owned.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_parses_all_five_contract_cli_modes() {
        let pk = McpCli::try_parse_from([
            "basepass-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--print-public-key",
        ])
        .expect("parse --print-public-key");
        assert!(pk.print_public_key);
        assert_eq!(pk.effective_transport(), None);

        let claim = McpCli::try_parse_from([
            "basepass-mcp",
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

        let welcome = McpCli::try_parse_from([
            "basepass-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--accept-welcome",
        ])
        .expect("parse --accept-welcome");
        assert!(welcome.accept_welcome);
        assert_eq!(welcome.effective_transport(), None);

        let stdio = McpCli::try_parse_from([
            "basepass-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--transport",
            "stdio",
        ])
        .expect("parse --transport stdio");
        assert_eq!(stdio.effective_transport(), Some(TransportArg::Stdio));

        let http = McpCli::try_parse_from([
            "basepass-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--transport",
            "http",
            "--bind",
            "127.0.0.1:7460",
            "--token-env",
            "BASEPASS_MCP_TOKEN",
        ])
        .expect("parse --transport http");
        assert_eq!(http.effective_transport(), Some(TransportArg::Http));
        assert_eq!(http.bind, DEFAULT_HTTP_BIND_ADDR);
        assert_eq!(http.token_env, "BASEPASS_MCP_TOKEN");
    }

    #[test]
    fn clap_rejects_any_auto_approve_flag() {
        for forbidden in [
            "--auto-approve",
            "--auto-approve-scoped-readonly",
            "--allow-non-loopback",
            "--token",
        ] {
            let res =
                McpCli::try_parse_from(["basepass-mcp", "--seat-dir", "/tmp/seat", forbidden]);
            assert!(
                res.is_err(),
                "flag '{forbidden}' must NOT exist on basepass-mcp CLI"
            );
        }
    }

    #[test]
    fn bearer_token_env_resolver_enforces_presence_and_syntax() {
        let missing = resolve_http_bearer_token_with("BASEPASS_MCP_TOKEN", |_| None);
        assert!(matches!(missing, Err(McpError::InvalidConfiguration(_))));

        let malformed = resolve_http_bearer_token_with("BASEPASS_MCP_TOKEN", |_| {
            Some("not_a_valid_seat_token".to_owned())
        });
        assert!(matches!(malformed, Err(McpError::InvalidConfiguration(_))));

        let (generated, _verifier) = SeatBearerToken::generate([0x42; 16]).expect("gen token");
        let valid_raw = generated.expose_secret().to_owned();
        let resolved =
            resolve_http_bearer_token_with("BASEPASS_MCP_TOKEN", |_| Some(valid_raw.clone()))
                .expect("valid pbseat token");
        assert_eq!(resolved.as_str(), valid_raw);
    }

    #[tokio::test]
    async fn run_cli_refuses_non_loopback_http_bind() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cli = McpCli::try_parse_from([
            "basepass-mcp",
            "--seat-dir",
            tmp.path().to_str().expect("utf8 path"),
            "--transport",
            "http",
            "--bind",
            "0.0.0.0:7460",
            "--token-env",
            "BASEPASS_MCP_TOKEN",
        ])
        .expect("parse");

        let err = run_cli(cli).await.expect_err("non-loopback must fail");
        assert!(matches!(
            err,
            McpError::Auth(agent_seat::mcp::SeatAuthError::NonLoopbackBindRefused { .. })
        ));
    }
}
