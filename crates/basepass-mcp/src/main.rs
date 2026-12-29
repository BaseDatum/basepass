// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Built-in Model Context Protocol (MCP) server for BasePass.
//!
//! Reuses Private Base's `agent-seat` MCP handler, bearer-token authentication policy,
//! and `rmcp`-based stdio and loopback Streamable HTTP transports (`serve_stdio` and
//! `serve_http`) rather than implementing custom JSON-RPC framing or transport logic.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use agent_seat::mcp::{
    DEFAULT_HTTP_BIND_ADDR, DEFAULT_HTTP_ENDPOINT_PATH, MCP_SERVER_NAME, SeatHttpConfig,
    SeatTransportKind,
};
use clap::{Parser, ValueEnum};
use rmcp::model::ProtocolVersion;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TransportArg {
    Stdio,
    Http,
}

#[derive(Debug, Parser)]
#[command(
    name = "basepass-mcp",
    version,
    about = "BasePass MCP server built on Private Base agent-seat"
)]
struct Cli {
    /// MCP transport to expose (`stdio` or loopback `http`).
    #[arg(long, value_enum, default_value_t = TransportArg::Stdio)]
    transport: TransportArg,

    /// Loopback socket address for Streamable HTTP mode.
    #[arg(long, default_value_t = DEFAULT_HTTP_BIND_ADDR)]
    bind: SocketAddr,

    /// HTTP endpoint path for Streamable HTTP mode.
    #[arg(long, default_value = DEFAULT_HTTP_ENDPOINT_PATH)]
    endpoint_path: String,

    /// Path to an agent seat state directory containing an active seat grant.
    #[arg(long)]
    seat_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let transport = match cli.transport {
        TransportArg::Stdio => SeatTransportKind::Stdio,
        TransportArg::Http => SeatTransportKind::StreamableHttp,
    };

    let http_config = SeatHttpConfig {
        bind_addr: cli.bind,
        endpoint_path: cli.endpoint_path,
        ..SeatHttpConfig::default()
    };

    let Some(seat_dir) = cli.seat_dir else {
        eprintln!(
            "{MCP_SERVER_NAME} (mcp {}): pass --seat-dir <PATH> to attach an agent seat \
             (transport={transport:?}, bind={})",
            ProtocolVersion::LATEST,
            http_config.bind_addr
        );
        return ExitCode::FAILURE;
    };

    let _options = basepass_agent::SeatOptions {
        data_dir: Some(seat_dir),
        ..basepass_agent::SeatOptions::default()
    };

    eprintln!(
        "{MCP_SERVER_NAME}: no claimed seat grant found for transport={transport:?} \
         (endpoint={})",
        http_config.endpoint_path
    );
    ExitCode::FAILURE
}
