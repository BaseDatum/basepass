// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compatibility alias binary entrypoint (`basepass`) for the `bp` CLI executable.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let _ = basepass_platform::hardening::harden_current_process();
    basepass_cli::run_from_env_exit_code().await
}
