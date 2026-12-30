// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rune-free command-line interface (`basepass`) for BasePass.
//!
//! Provides terminal and automation workflows for unlocking vaults, reading items and
//! TOTP codes, injecting secrets into subprocess environments, managing Sends and
//! Requests, and delegating desktop biometric prompts over `basepass-ipc`.

#![forbid(unsafe_code)]

mod agent;
mod browser;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "basepass",
    version,
    about = "End-to-end encrypted password manager CLI built on Private Base"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print workspace protocol and binary version information.
    Status,
    /// Manage scoped AI agent seats and audit activity.
    Agent(agent::AgentArgs),
    /// Register WebExtension native messaging host manifests.
    Browser(browser::BrowserArgs),
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Status) | None => {
            println!(
                "basepass {} (ipc v{})",
                env!("CARGO_PKG_VERSION"),
                basepass_ipc::PROTOCOL_VERSION
            );
        }
        Some(Command::Agent(args)) => {
            if let Err(err) = agent::run_agent_command(args).await {
                eprintln!("basepass: {err}");
                std::process::exit(1);
            }
        }
        Some(Command::Browser(args)) => {
            if let Err(err) = browser::run_browser_command(args) {
                eprintln!("basepass: {err}");
                std::process::exit(1);
            }
        }
    }
}
