// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Out-of-process COM LocalServer executable for the Arxiph Windows 11 passkey plugin.
//!
//! Referenced by `platforms/windows/AppxManifest.xml` (`<com:ExeServer Executable="arxiph-win-plugin.exe">`).
//! On non-Windows targets this binary compiles cleanly with zero `unsafe` code and exits with
//! an informative platform error.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use arxiph_win_plugin::{
    ARXIPH_PLUGIN_CLSID_STR, ARXIPH_PLUGIN_DISPLAY_NAME, AddAuthenticatorConfig,
    IpcDesktopPasskeyBridge, WinPluginError, is_supported_target, query_plugin_authenticator_state,
    register_plugin_authenticator, unregister_plugin_authenticator,
};

#[tokio::main]
async fn main() -> ExitCode {
    let _ = arxiph_platform::hardening::harden_current_process();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("arxiph-win-plugin: {err}");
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
                let _ = arxiph_win_plugin::handler::parse_spki_p256_uncompressed(&pubkey)?;
            }
            println!(
                "Registered {ARXIPH_PLUGIN_DISPLAY_NAME} passkey plugin (CLSID {{{ARXIPH_PLUGIN_CLSID_STR}}}, opSigningPubKey={} bytes).",
                pubkey.len()
            );
            Ok(())
        }
        Some("--unregister") => {
            #[cfg(windows)]
            {
                let _ = arxiph_win_plugin::com_server::clear_plugin_credentials();
            }
            unregister_plugin_authenticator()?;
            #[cfg(windows)]
            {
                arxiph_win_plugin::webauthn_dll::delete_persisted_op_signing_pubkey()?;
            }
            println!(
                "Unregistered {ARXIPH_PLUGIN_DISPLAY_NAME} passkey plugin (CLSID {{{ARXIPH_PLUGIN_CLSID_STR}}})."
            );
            Ok(())
        }
        Some("--clear-credentials") => {
            #[cfg(windows)]
            {
                arxiph_win_plugin::com_server::clear_plugin_credentials()?;
                println!(
                    "Cleared Windows CredUI passkey metadata cache for {ARXIPH_PLUGIN_DISPLAY_NAME}."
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
                "clsid": ARXIPH_PLUGIN_CLSID_STR,
                "display_name": ARXIPH_PLUGIN_DISPLAY_NAME,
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
                    println!("Confirm pairing code in Arxiph Desktop: {code}");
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

    use arxiph_win_plugin::PluginAuthenticatorHandler;
    use arxiph_win_plugin::com_server::{CLSID_ARXIPH_PLUGIN, ComServerRegistration};
    use arxiph_win_plugin::webauthn_dll::{CngP256SignatureVerifier, WebAuthnPluginLibrary};

    // Query pbOpSigningPubKey directly from System32\webauthn.dll; never trust user-writable
    // Credential Manager storage and fail closed if unavailable.
    let lib = WebAuthnPluginLibrary::load()?;
    let pubkey = lib.get_operation_signing_public_key(CLSID_ARXIPH_PLUGIN)?;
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
        "Arxiph Windows 11 Passkey Plugin Host (CLSID {{{ARXIPH_PLUGIN_CLSID_STR}}})\n\
         \n\
         USAGE:\n\
           arxiph-win-plugin [-Embedding | --serve]\n\
           arxiph-win-plugin --register\n\
           arxiph-win-plugin --unregister\n\
           arxiph-win-plugin --pair\n\
           arxiph-win-plugin --status"
    );
}
