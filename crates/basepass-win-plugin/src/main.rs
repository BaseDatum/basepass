// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Out-of-process COM LocalServer executable for the BasePass Windows 11 passkey plugin.
//!
//! Referenced by `platforms/windows/AppxManifest.xml` (`<com:ExeServer Executable="basepass-win-plugin.exe">`).
//! On non-Windows targets this binary compiles cleanly with zero `unsafe` code and exits with
//! an informative platform error.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use basepass_win_plugin::{
    AddAuthenticatorConfig, BASEPASS_PLUGIN_CLSID_STR, BASEPASS_PLUGIN_DISPLAY_NAME,
    IpcDesktopPasskeyBridge, WinPluginError, is_supported_target, query_plugin_authenticator_state,
    register_plugin_authenticator, unregister_plugin_authenticator,
};

#[tokio::main]
async fn main() -> ExitCode {
    let _ = basepass_platform::hardening::harden_current_process();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("basepass-win-plugin: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), WinPluginError> {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("--help" | "-h") => {
            print_usage();
            Ok(())
        }
        Some("--register") => {
            let pubkey = register_plugin_authenticator(&AddAuthenticatorConfig::default())?;
            println!(
                "Registered {BASEPASS_PLUGIN_DISPLAY_NAME} passkey plugin (CLSID {{{BASEPASS_PLUGIN_CLSID_STR}}}, opSigningPubKey={} bytes).",
                pubkey.len()
            );
            Ok(())
        }
        Some("--unregister") => {
            unregister_plugin_authenticator()?;
            println!(
                "Unregistered {BASEPASS_PLUGIN_DISPLAY_NAME} passkey plugin (CLSID {{{BASEPASS_PLUGIN_CLSID_STR}}})."
            );
            Ok(())
        }
        Some("--status") => {
            let bridge = IpcDesktopPasskeyBridge::with_defaults()?;
            let paired = bridge.is_paired()?;
            let plugin_state = query_plugin_authenticator_state().ok();
            let summary = serde_json::json!({
                "supported_target": is_supported_target(),
                "clsid": BASEPASS_PLUGIN_CLSID_STR,
                "display_name": BASEPASS_PLUGIN_DISPLAY_NAME,
                "paired": paired,
                "windows_plugin_state": plugin_state,
            });
            println!("{summary}");
            Ok(())
        }
        Some("--pair") => {
            let bridge = IpcDesktopPasskeyBridge::with_defaults()?;
            let creds = bridge
                .pair_with_desktop(|code| {
                    println!("Confirm pairing code in BasePass Desktop: {code}");
                })
                .await?;
            println!(
                "Paired Windows passkey plugin (client_id={}).",
                creds.client_id
            );
            Ok(())
        }
        Some("-Embedding" | "/Embedding" | "--serve") | None => serve_com().await,
        Some(other) => Err(WinPluginError::InvalidCbor(format!(
            "unrecognized argument '{other}' (use --help)"
        ))),
    }
}

#[cfg(windows)]
async fn serve_com() -> Result<(), WinPluginError> {
    use std::sync::Arc;

    use basepass_win_plugin::PluginAuthenticatorHandler;
    use basepass_win_plugin::com_server::ComServerRegistration;

    let bridge = Arc::new(IpcDesktopPasskeyBridge::with_defaults()?);
    let handler = Arc::new(PluginAuthenticatorHandler::new(Arc::clone(&bridge)));
    let registration = ComServerRegistration::register(handler, tokio::runtime::Handle::current())?;

    let _ = tokio::signal::ctrl_c().await;
    drop(registration);
    bridge.close().await;
    Ok(())
}

#[cfg(not(windows))]
async fn serve_com() -> Result<(), WinPluginError> {
    Err(WinPluginError::UnsupportedPlatform)
}

fn print_usage() {
    println!(
        "BasePass Windows 11 Passkey Plugin Host (CLSID {{{BASEPASS_PLUGIN_CLSID_STR}}})\n\
         \n\
         USAGE:\n\
           basepass-win-plugin [-Embedding | --serve]\n\
           basepass-win-plugin --register\n\
           basepass-win-plugin --unregister\n\
           basepass-win-plugin --pair\n\
           basepass-win-plugin --status"
    );
}
