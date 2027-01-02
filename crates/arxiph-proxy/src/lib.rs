// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Agent Secrets Data Plane (`arxiph-proxy`).
//!
//! Keeps AI agents strictly separated from raw secret values while remaining 100% Rune-free
//! (`#![forbid(unsafe_code)]`) and strictly local/loopback-only:
//! - [`ca`]: Per-vault local ECDSA P-384 CA backed by the OS keystore (or in-memory test keystore).
//!   **Never installed in any system trust store** — exposed solely via per-tool env variables.
//! - [`tls`]: Strict hybrid / post-quantum-only TLS 1.3 transport builders (`Standard` and
//!   `CNSA 2.0`) with zero silent fallback to classical-only key exchange.
//! - [`policy`]: Host-bound secret injection rules, seat grants (`Always`, `AskEachTime`,
//!   `AskOncePerSession`, optional expiry), interactive approval gate, and metadata-only audit log.
//! - [`http_proxy`]: Loopback-only HTTP(S) proxy (`127.0.0.1:7461` default) with per-seat Basic
//!   proxy authentication, blind `CONNECT` tunneling for non-rule hosts, selective TLS MITM for
//!   hosts with rules, `403 Forbidden` + audit on host-mismatch `cx://` references, response
//!   scrubbing, and AWS SigV4 re-signing.
//! - [`endpoints`]: Fixed stable localhost ports per vault for Redis (`AUTH`), Postgres
//!   (`SCRAM-SHA-256` pgwire), and mTLS client-certificate endpoints.
//! - [`connect`]: One-click Connect / diff preview / backup / byte-for-byte Disconnect for
//!   Claude Code, Codex, Cursor, Gemini CLI, OpenCode, and VS Code.
//! - [`env_hook`]: `.arxiph` project manifest parser, `cx://` `.env` checker, and direnv-style
//!   shell hooks (`zsh`, `bash`, `fish`, `powershell`).

#![forbid(unsafe_code)]

mod atomic_file;
mod connect_render;
mod endpoints_config;
mod endpoints_mtls;
mod endpoints_pg;
mod endpoints_pg_wire;
mod endpoints_redis;
mod http_forward;
mod http_inject;
mod http_proxy_config;
mod http_wire;
mod policy_matching;
mod policy_rules;
mod policy_types;
mod ssrf;

pub mod ca;
pub mod connect;
pub mod endpoints;
pub mod env_hook;
pub mod http_proxy;
pub mod policy;
pub mod scrub;
pub mod sigv4;
pub mod tls;

/// Default loopback bind host for the local outbound HTTP(S) proxy.
pub const DEFAULT_PROXY_HOST: &str = "127.0.0.1";

/// Default loopback bind port for the local outbound HTTP(S) proxy.
pub const DEFAULT_PROXY_PORT: u16 = 7461;
