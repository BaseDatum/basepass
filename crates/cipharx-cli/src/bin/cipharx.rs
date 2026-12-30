// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compatibility alias binary entrypoint (`cipharx`) for the `cx` CLI executable.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let _ = cipharx_platform::hardening::harden_current_process();
    cipharx_cli::run_from_env_exit_code().await
}
