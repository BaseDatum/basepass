// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Out-of-process COM LocalServer executable for the CiphArx Windows 11 passkey plugin.
//!
//! Referenced by `platforms/windows/AppxManifest.xml` (`<com:ExeServer Executable="cipharx-win-plugin.exe">`).
//! On non-Windows targets this binary compiles cleanly with zero `unsafe` code and exits with
//! an informative platform error.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use cipharx_win_plugin::{
    AddAuthenticatorConfig, CIPHARX_PLUGIN_CLSID_STR, CIPHARX_PLUGIN_DISPLAY_NAME,
    IpcDesktopPasskeyBridge, WinPluginError, is_supported_target, query_plugin_authenticator_state,
    register_plugin_authenticator, unregister_plugin_authenticator,
};

#[tokio::main]
async fn main() -> ExitCode {
    let _ = cipharx_platform::hardening::harden_current_process();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("cipharx-win-plugin: {err}");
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
            #[cfg(windows)]
            {
                if pubkey.is_empty() {
                    return Err(WinPluginError::InvalidRequestSignature(
                        "WebAuthNPluginAddAuthenticator returned empty pbOpSigningPubKey"
                            .to_owned(),
                    ));
                }
                cipharx_win_plugin::webauthn_dll::persist_op_signing_pubkey(&pubkey)?;
            }
            println!(
                "Registered {CIPHARX_PLUGIN_DISPLAY_NAME} passkey plugin (CLSID {{{CIPHARX_PLUGIN_CLSID_STR}}}, opSigningPubKey={} bytes persisted).",
                pubkey.len()
            );
            Ok(())
        }
        Some("--unregister") => {
            #[cfg(windows)]
            {
                let _ = cipharx_win_plugin::com_server::clear_plugin_credentials();
            }
            unregister_plugin_authenticator()?;
            #[cfg(windows)]
            {
                cipharx_win_plugin::webauthn_dll::delete_persisted_op_signing_pubkey()?;
            }
            println!(
                "Unregistered {CIPHARX_PLUGIN_DISPLAY_NAME} passkey plugin (CLSID {{{CIPHARX_PLUGIN_CLSID_STR}}})."
            );
            Ok(())
        }
        Some("--clear-credentials") => {
            #[cfg(windows)]
            {
                cipharx_win_plugin::com_server::clear_plugin_credentials()?;
                println!(
                    "Cleared Windows CredUI passkey metadata cache for {CIPHARX_PLUGIN_DISPLAY_NAME}."
                );
                Ok(())
            }
            #[cfg(not(windows))]
            {
                Err(WinPluginError::UnsupportedPlatform)
            }
        }
        Some("--status") => {
            let bridge = IpcDesktopPasskeyBridge::with_defaults()?;
            let paired = bridge.is_paired()?;
            let plugin_state = query_plugin_authenticator_state().ok();
            let summary = serde_json::json!({
                "supported_target": is_supported_target(),
                "clsid": CIPHARX_PLUGIN_CLSID_STR,
                "display_name": CIPHARX_PLUGIN_DISPLAY_NAME,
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
                    println!("Confirm pairing code in CiphArx Desktop: {code}");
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

    use cipharx_win_plugin::PluginAuthenticatorHandler;
    use cipharx_win_plugin::com_server::ComServerRegistration;
    use cipharx_win_plugin::webauthn_dll::{
        CngP256SignatureVerifier, load_persisted_op_signing_pubkey,
    };

    // Fail closed if pbOpSigningPubKey is missing or invalid; never serve unverified requests.
    let pubkey = load_persisted_op_signing_pubkey()?;
    let verifier = Arc::new(CngP256SignatureVerifier::from_spki_bytes(&pubkey)?);

    let bridge = Arc::new(IpcDesktopPasskeyBridge::with_defaults()?);
    let handler = Arc::new(
        PluginAuthenticatorHandler::new_fail_closed(Arc::clone(&bridge))
            .with_signature_verifier(verifier),
    );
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
        "CiphArx Windows 11 Passkey Plugin Host (CLSID {{{CIPHARX_PLUGIN_CLSID_STR}}})\n\
         \n\
         USAGE:\n\
           cipharx-win-plugin [-Embedding | --serve]\n\
           cipharx-win-plugin --register\n\
           cipharx-win-plugin --unregister\n\
           cipharx-win-plugin --pair\n\
           cipharx-win-plugin --status"
    );
}
