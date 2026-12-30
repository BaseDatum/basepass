// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Executable entrypoint for the BasePass WebExtension Native Messaging Host.
//!
//! Reads 4-byte native-endian length-prefixed UTF-8 JSON frames from `stdin`, bridges
//! requests to `basepass-app` over authenticated post-quantum X-Wing `basepass-ipc`, and
//! writes length-prefixed JSON responses to `stdout`. Exits cleanly with code `0` on EOF.

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use basepass_ipc::MAX_CLIENT_LABEL_BYTES;
use basepass_native_host::bridge::{BridgeConfig, DEFAULT_CLIENT_LABEL, NativeHostBridge};
use basepass_platform::ipc::IpcEndpoint;

fn build_config_from_env_and_args() -> Result<BridgeConfig, String> {
    let mut cfg = BridgeConfig::default_for_current_os()
        .map_err(|err| format!("failed to resolve native host configuration: {err}"))?;

    if let Ok(raw_endpoint) = std::env::var("BASEPASS_IPC_ENDPOINT") {
        let trimmed = raw_endpoint.trim();
        if !trimmed.is_empty() {
            #[cfg(windows)]
            {
                cfg.endpoint = IpcEndpoint::NamedPipe(trimmed.to_owned());
            }
            #[cfg(not(windows))]
            {
                cfg.endpoint = IpcEndpoint::UnixPath(PathBuf::from(trimmed));
            }
        }
    }

    if let Ok(raw_creds) = std::env::var("BASEPASS_NATIVE_HOST_CREDENTIALS") {
        let trimmed = raw_creds.trim();
        if !trimmed.is_empty() {
            cfg.credentials_path = PathBuf::from(trimmed);
        }
    }

    // Browsers pass the calling extension origin or add-on ID as positional argv entries.
    if let Some(caller_hint) = std::env::args()
        .skip(1)
        .find(|arg| !arg.starts_with('-') && !arg.trim().is_empty())
    {
        let candidate = format!("{DEFAULT_CLIENT_LABEL} ({})", caller_hint.trim());
        if candidate.len() <= MAX_CLIENT_LABEL_BYTES {
            cfg.default_client_label = candidate;
        }
    }

    Ok(cfg)
}

fn run() -> Result<(), String> {
    let cfg = build_config_from_env_and_args()?;
    let mut bridge = NativeHostBridge::new(cfg)
        .map_err(|err| format!("failed to initialize native host bridge: {err}"))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to initialize async runtime: {err}"))?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();

    let result = runtime.block_on(bridge.serve_io(&mut stdin_lock, &mut stdout_lock));
    bridge.close();

    result.map_err(|err| format!("native messaging loop terminated with error: {err}"))
}

fn main() -> ExitCode {
    let _ = basepass_platform::hardening::harden_current_process();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("basepass-native-host: {err}");
            ExitCode::FAILURE
        }
    }
}
