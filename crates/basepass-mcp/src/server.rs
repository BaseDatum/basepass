// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Stdio and loopback-only Streamable HTTP transports for [`BasePassMcpHandler`].
//!
//! Reuses `rmcp =3.17.0` transports and Private Base `agent_seat::mcp`'s `Host`/`Origin`
//! validation, constant-time BLAKE3 `pbseat_...` bearer authentication middleware, and
//! loopback bind enforcement. Non-loopback HTTP binds are unconditionally refused.

use std::net::SocketAddr;
use std::sync::Arc;

use agent_seat::mcp::{
    HttpAuthPolicy, SeatAuthError, SeatHttpConfig, SeatServerError, SeatTokenVerifier,
    SeatTransportKind, ensure_loopback_bind, mcp_http_auth_middleware,
};
use axum::Router;
use rmcp::ServiceExt;
use rmcp::service::{RoleServer, RunningService};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::handler::BasePassMcpHandler;

/// Running handle for a BasePass MCP server over stdio or loopback Streamable HTTP.
pub struct BasePassMcpServer {
    transport: SeatTransportKind,
    local_addr: Option<SocketAddr>,
    endpoint_url: Option<String>,
    cancel: CancellationToken,
    join_handle: Option<JoinHandle<Result<(), McpError>>>,
}

impl BasePassMcpServer {
    /// Transport mode backing this server instance.
    #[must_use]
    pub const fn transport(&self) -> SeatTransportKind {
        self.transport
    }

    /// Bound loopback TCP address for Streamable HTTP servers (`None` for stdio).
    #[must_use]
    pub const fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Full loopback HTTP endpoint URL (e.g., `http://127.0.0.1:7460/mcp`) for HTTP servers.
    #[must_use]
    pub fn endpoint_url(&self) -> Option<&str> {
        self.endpoint_url.as_deref()
    }

    /// Clone of the [`CancellationToken`] that triggers graceful server shutdown.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Trigger graceful shutdown and wait for the background server task to exit.
    pub async fn shutdown(mut self) -> Result<(), McpError> {
        self.cancel.cancel();
        self.await_task().await
    }

    /// Wait for the server task to finish without cancelling first.
    pub async fn wait(mut self) -> Result<(), McpError> {
        self.await_task().await
    }

    async fn await_task(&mut self) -> Result<(), McpError> {
        if let Some(handle) = self.join_handle.take() {
            handle
                .await
                .map_err(|err| McpError::Server(SeatServerError::Join(err.to_string())))?
        } else {
            Ok(())
        }
    }
}

impl Drop for BasePassMcpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Build an Axum [`Router`] mounting [`BasePassMcpHandler`] over `rmcp`'s
/// [`StreamableHttpService`] behind `agent_seat::mcp::mcp_http_auth_middleware`
/// (`Host`, `Origin`, and constant-time BLAKE3 Bearer-only auth).
pub fn build_http_router(
    handler: BasePassMcpHandler,
    auth_policy: Arc<HttpAuthPolicy>,
    config: &SeatHttpConfig,
    cancellation_token: CancellationToken,
) -> Router {
    let http_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(auth_policy.allowed_hosts().to_vec())
        .with_allowed_origins(auth_policy.allowed_origins().to_vec())
        .enforce_origin_validation()
        .with_legacy_session_mode(config.legacy_session_mode)
        .with_json_response(config.json_response)
        .with_sse_keep_alive(None)
        .with_cancellation_token(cancellation_token)
        .with_max_request_body_bytes(config.max_request_body_bytes);

    let service: StreamableHttpService<BasePassMcpHandler, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(handler.clone()),
            Arc::new(LocalSessionManager::default()),
            http_config,
        );

    let path = normalize_endpoint_path(&config.endpoint_path);

    Router::new()
        .route_service(&path, service)
        .layer(axum::middleware::from_fn_with_state(
            auth_policy,
            mcp_http_auth_middleware,
        ))
}

/// Start [`BasePassMcpHandler`] on a strictly loopback-only Streamable HTTP socket with
/// `pbseat_...` bearer token verification via [`SeatTokenVerifier`] and [`HttpAuthPolicy`].
///
/// Unconditionally refuses non-loopback bind addresses (`allow_non_loopback` is NEVER enabled).
pub async fn serve_http(
    handler: BasePassMcpHandler,
    token_verifier: SeatTokenVerifier,
    config: SeatHttpConfig,
) -> Result<BasePassMcpServer, McpError> {
    // BasePass ships no server: `allow_non_loopback` MUST remain false unconditionally.
    if config.allow_non_loopback {
        return Err(McpError::Auth(SeatAuthError::NonLoopbackBindRefused {
            addr: config.bind_addr,
        }));
    }
    ensure_loopback_bind(config.bind_addr, false)?;

    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let auth_policy = Arc::new(HttpAuthPolicy::new(
        token_verifier,
        config.allowed_hosts.clone(),
        config.allowed_origins.clone(),
    ));
    let cancel = CancellationToken::new();
    let router = build_http_router(handler, auth_policy, &config, cancel.child_token());

    let endpoint_path = normalize_endpoint_path(&config.endpoint_path);
    let endpoint_url = format!("http://{local_addr}{endpoint_path}");

    let task_ct = cancel.clone();
    let join_handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move { task_ct.cancelled_owned().await })
            .await
            .map_err(McpError::Io)
    });

    Ok(BasePassMcpServer {
        transport: SeatTransportKind::StreamableHttp,
        local_addr: Some(local_addr),
        endpoint_url: Some(endpoint_url),
        cancel,
        join_handle: Some(join_handle),
    })
}

/// Serve [`BasePassMcpHandler`] over an arbitrary async reader/writer pair (e.g., `tokio::io::duplex`).
pub async fn serve_io<R, W>(
    handler: BasePassMcpHandler,
    reader: R,
    writer: W,
    cancellation_token: CancellationToken,
) -> Result<RunningService<RoleServer, BasePassMcpHandler>, McpError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    handler
        .serve_with_ct((reader, writer), cancellation_token)
        .await
        .map_err(|err| McpError::Protocol(err.to_string()))
}

/// Serve [`BasePassMcpHandler`] over process stdio (`rmcp::transport::stdio()`).
pub async fn serve_stdio(handler: BasePassMcpHandler) -> Result<BasePassMcpServer, McpError> {
    let cancel = CancellationToken::new();
    let task_ct = cancel.clone();
    let join_handle = tokio::spawn(async move {
        let running = handler
            .serve_with_ct(rmcp::transport::stdio(), task_ct)
            .await
            .map_err(|err| McpError::Protocol(err.to_string()))?;
        let _ = running
            .waiting()
            .await
            .map_err(|err| McpError::Server(SeatServerError::Join(err.to_string())))?;
        Ok(())
    });

    Ok(BasePassMcpServer {
        transport: SeatTransportKind::Stdio,
        local_addr: None,
        endpoint_url: None,
        cancel,
        join_handle: Some(join_handle),
    })
}

fn normalize_endpoint_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}
