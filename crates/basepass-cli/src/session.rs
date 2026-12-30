// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault path resolution, ephemeral `BP_SESSION` env token codec, desktop X-Wing IPC client,
//! interactive masked prompts, and terminal styling helpers for `bp`.
//!
//! ## Ephemeral session rule (Wave 3 Owner Ruling #3)
//! `bp unlock` without IPC emits **only** an ephemeral `BP_SESSION` environment token (`--raw`).
//! No session file is ever written to disk.

use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use basepass_crypto::secret::{
    ExposeSecret, SecretString, secret_string, serde_helpers as secret_serde,
};
use basepass_ipc::{ClientCredentials, IpcRequest, IpcResponse, PairingKey, UnlockMethod};
use basepass_platform::ipc::{
    AuthenticatedClientChannel, IpcConnection, IpcEndpoint, IpcTransportError,
    default_ipc_endpoint, pair_client_over_connection,
};
use basepass_store::{BasePassVault, VaultOpenOptions, VaultProfile, VaultStore as _};
use inquire::{Password, PasswordDisplayMode, Text};
use owo_colors::OwoColorize as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::exit::{CliError, CliExitCode};

/// Environment variable holding an ephemeral `bp unlock --no-ipc --raw` session token.
pub const ENV_BP_SESSION: &str = "BP_SESSION";

/// Environment variable supplying a master password for non-interactive CLI access.
pub const ENV_MASTER_PASSWORD: &str = "BASEPASS_MASTER_PASSWORD";

/// Environment variable overriding the default local BasePass vault database path.
pub const ENV_VAULT_PATH: &str = "BASEPASS_VAULT_PATH";

/// Prefix identifying version-1 ephemeral `BP_SESSION` tokens.
pub const BP_SESSION_PREFIX: &str = "bp_sess_v1.";

/// Default lifetime of an ephemeral `BP_SESSION` token (30 minutes).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 1_800;

/// Filename storing X-Wing local IPC client pairing credentials (NOT a vault session file).
const CLI_IPC_PAIRING_FILENAME: &str = "cli-ipc-pairing.json";

/// Timeout applied when probing desktop IPC socket reachability so `bp` never hangs.
const IPC_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Default human-readable client label shown in the desktop IPC pairing approval modal.
const CLI_IPC_CLIENT_LABEL: &str = "BasePass CLI (bp)";

/// Current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Current Unix timestamp in seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Generate a fresh UUIDv7 using `now_ms` and OS CSPRNG entropy.
pub fn generate_uuid_v7(now_ms: u64) -> Result<Uuid, CliError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand)
        .map_err(|err| CliError::general(format!("OS CSPRNG unavailable: {err}")))?;
    Ok(uuid::Builder::from_unix_timestamp_millis(now_ms, &rand).into_uuid())
}

/// Return `true` when stdout is an interactive terminal and `NO_COLOR` is unset.
#[must_use]
pub fn color_enabled() -> bool {
    io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// Format a section heading with subtle accent styling when color is enabled.
#[must_use]
pub fn style_heading(text: &str) -> String {
    if color_enabled() {
        format!("{}", text.cyan().bold())
    } else {
        text.to_owned()
    }
}

/// Format a dim secondary label when color is enabled.
#[must_use]
pub fn style_dim(text: &str) -> String {
    if color_enabled() {
        format!("{}", text.dimmed())
    } else {
        text.to_owned()
    }
}

/// Format a warning/status highlight when color is enabled.
#[must_use]
pub fn style_warn(text: &str) -> String {
    if color_enabled() {
        format!("{}", text.yellow().bold())
    } else {
        text.to_owned()
    }
}

/// Resolve the vault database path from `--vault`, `BASEPASS_VAULT_PATH`, or OS data directory.
pub fn resolve_vault_path(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(CliError::usage("--vault path must not be empty"));
        }
        return Ok(path.to_path_buf());
    }

    if let Ok(env_path) = std::env::var(ENV_VAULT_PATH) {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }

    let base_dir = dirs::data_local_dir().ok_or_else(|| {
        CliError::general(
            "could not determine default BasePass data directory; pass --vault <PATH>",
        )
    })?;

    #[cfg(any(target_os = "macos", windows))]
    let subdir = "BasePass";
    #[cfg(not(any(target_os = "macos", windows)))]
    let subdir = "basepass";

    Ok(base_dir.join(subdir).join("personal.db"))
}

/// Decoded contents of an ephemeral `BP_SESSION` environment token (strictly in RAM).
#[derive(Clone)]
pub struct DecodedSession {
    pub vault_path: Option<PathBuf>,
    pub password: SecretString,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct BpSessionPayload {
    v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<String>,
    #[serde(with = "secret_serde::secret_string")]
    secret: SecretString,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    nonce_hex: String,
}

/// Encode an ephemeral `BP_SESSION` token (never written to disk).
pub fn encode_bp_session_token(
    password: &SecretString,
    vault_path: Option<&Path>,
    now_secs: u64,
    ttl_secs: u64,
) -> Result<SecretString, CliError> {
    if ttl_secs == 0 {
        return Err(CliError::usage("session TTL must be greater than zero"));
    }
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|err| CliError::general(format!("OS CSPRNG unavailable: {err}")))?;
    let nonce_hex = hex::encode(nonce);
    nonce.zeroize();

    let payload = BpSessionPayload {
        v: 1,
        vault: vault_path.map(|p| p.to_string_lossy().into_owned()),
        secret: password.clone(),
        issued_at_unix_secs: now_secs,
        expires_at_unix_secs: now_secs.saturating_add(ttl_secs),
        nonce_hex,
    };

    let mut json_buf = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *json_buf, &payload)
        .map_err(|err| CliError::general(format!("failed encoding session token: {err}")))?;
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(json_buf.as_slice()));
    let mut token = Zeroizing::new(String::with_capacity(
        BP_SESSION_PREFIX.len() + encoded.len(),
    ));
    token.push_str(BP_SESSION_PREFIX);
    token.push_str(&encoded);
    Ok(secret_string(std::mem::take(&mut *token)))
}

/// Decode and validate expiry of an ephemeral `BP_SESSION` token.
pub fn decode_bp_session_token(
    raw: &SecretString,
    now_secs: u64,
) -> Result<DecodedSession, CliError> {
    let trimmed = raw.expose_secret().trim();
    let Some(b64) = trimmed.strip_prefix(BP_SESSION_PREFIX) else {
        return Err(CliError::auth(
            "invalid BP_SESSION token format; run `bp unlock --no-ipc --raw` to obtain a fresh token",
        ));
    };

    let decoded_bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
        CliError::auth("malformed BP_SESSION token encoding; run `bp unlock --no-ipc --raw`")
    })?);

    let payload: BpSessionPayload = serde_json::from_slice(&decoded_bytes).map_err(|_| {
        CliError::auth("corrupted BP_SESSION token payload; run `bp unlock --no-ipc --raw`")
    })?;

    if payload.v != 1 {
        return Err(CliError::auth(format!(
            "unsupported BP_SESSION token version {}",
            payload.v
        )));
    }
    if now_secs >= payload.expires_at_unix_secs {
        return Err(CliError::auth(
            "BP_SESSION token has expired; run `bp unlock --no-ipc --raw` to renew",
        ));
    }

    Ok(DecodedSession {
        vault_path: payload.vault.map(PathBuf::from),
        password: payload.secret,
        issued_at_unix_secs: payload.issued_at_unix_secs,
        expires_at_unix_secs: payload.expires_at_unix_secs,
    })
}

/// Resolve a master password from `BP_SESSION`, `BASEPASS_MASTER_PASSWORD`, or an interactive
/// `inquire` zero-echo masked prompt when stdin is a TTY.
pub fn resolve_master_password_for_cli(
    prompt_message: &str,
    allow_prompt: bool,
) -> Result<SecretString, CliError> {
    if let Ok(raw_session) = std::env::var(ENV_BP_SESSION)
        && !raw_session.trim().is_empty()
    {
        let token = secret_string(raw_session);
        let decoded = decode_bp_session_token(&token, now_unix_secs())?;
        return Ok(decoded.password);
    }

    if let Ok(raw_pw) = std::env::var(ENV_MASTER_PASSWORD)
        && !raw_pw.is_empty()
    {
        return Ok(secret_string(raw_pw));
    }

    if allow_prompt && io::stdin().is_terminal() {
        return prompt_masked_secret(prompt_message);
    }

    Err(CliError::auth(format!(
        "vault is locked; run `bp unlock` interactively or set {ENV_BP_SESSION} / {ENV_MASTER_PASSWORD}"
    )))
}

/// Prompt interactively for a secret with zero-echo masking via `inquire`.
pub fn prompt_masked_secret(message: &str) -> Result<SecretString, CliError> {
    if !io::stdin().is_terminal() {
        return Err(CliError::auth(
            "interactive secret prompt requires a terminal (TTY); pass --password-stdin or set BP_SESSION",
        ));
    }
    let raw = Password::new(message)
        .with_display_mode(PasswordDisplayMode::Hidden)
        .without_confirmation()
        .prompt()
        .map_err(|err| CliError::auth(format!("secret prompt canceled or failed: {err}")))?;
    Ok(secret_string(raw))
}

/// Prompt interactively for a non-secret text value via `inquire::Text`.
pub fn prompt_text(message: &str, default: Option<&str>) -> Result<String, CliError> {
    if !io::stdin().is_terminal() {
        return Err(CliError::usage(format!(
            "missing required argument ({message}) in non-interactive mode"
        )));
    }
    let mut prompt = Text::new(message);
    if let Some(def) = default {
        prompt = prompt.with_default(def);
    }
    prompt
        .prompt()
        .map_err(|err| CliError::usage(format!("interactive prompt canceled or failed: {err}")))
}

/// Read a single secret value from stdin into a [`SecretString`], trimming trailing line endings.
pub fn read_secret_from_stdin() -> Result<SecretString, CliError> {
    let mut raw = Zeroizing::new(String::new());
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|err| CliError::general(format!("failed reading secret from stdin: {err}")))?;
    while raw.ends_with('\n') || raw.ends_with('\r') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(CliError::usage("secret read from stdin must not be empty"));
    }
    Ok(secret_string(std::mem::take(&mut *raw)))
}

/// Open a local [`BasePassVault`] at `vault_path` and unlock it if locked.
pub async fn open_and_unlock_vault(
    vault_path: &Path,
    allow_prompt: bool,
) -> Result<BasePassVault, CliError> {
    let vault_name = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("personal")
        .to_owned();

    let options = VaultOpenOptions::new(vault_name)
        .with_profile(VaultProfile::platform_default())
        .with_privatebase_options(privatebase::Options::new());

    let vault = BasePassVault::open(vault_path, options)
        .await
        .map_err(|err| {
            let mut cli_err = CliError::from_store(err);
            cli_err.message = format!(
                "failed to open vault '{}': {}",
                vault_path.display(),
                cli_err.message
            );
            cli_err
        })?;

    if vault.is_locked() {
        let password = match resolve_master_password_for_cli("Master password:", allow_prompt) {
            Ok(pw) => pw,
            Err(err) => {
                vault.close().await;
                return Err(err);
            }
        };
        if let Err(err) = vault.unlock_with_password(&password) {
            vault.close().await;
            return Err(CliError::auth(format!("failed to unlock vault: {err}")));
        }
    }

    Ok(vault)
}

/// Snapshot of desktop IPC reachability and reported lock status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesktopIpcProbe {
    pub reachable: bool,
    pub paired: bool,
    pub locked: Option<bool>,
    pub unlocked_vault_count: usize,
    pub desktop_protocol_version: Option<u16>,
    pub desktop_app_version: Option<String>,
}

/// Probe whether the BasePass desktop app's local IPC socket/pipe is listening, and query
/// status if paired. Never blocks longer than [`IPC_PROBE_TIMEOUT`].
pub async fn probe_desktop_ipc() -> DesktopIpcProbe {
    let Ok(endpoint) = default_ipc_endpoint() else {
        return DesktopIpcProbe {
            reachable: false,
            paired: false,
            locked: None,
            unlocked_vault_count: 0,
            desktop_protocol_version: None,
            desktop_app_version: None,
        };
    };

    let Ok(Ok(conn)) =
        tokio::time::timeout(IPC_PROBE_TIMEOUT, IpcConnection::connect(&endpoint)).await
    else {
        return DesktopIpcProbe {
            reachable: false,
            paired: load_cli_ipc_credentials().ok().flatten().is_some(),
            locked: None,
            unlocked_vault_count: 0,
            desktop_protocol_version: None,
            desktop_app_version: None,
        };
    };

    let Some(creds) = load_cli_ipc_credentials().ok().flatten() else {
        drop(conn);
        return DesktopIpcProbe {
            reachable: true,
            paired: false,
            locked: None,
            unlocked_vault_count: 0,
            desktop_protocol_version: None,
            desktop_app_version: None,
        };
    };

    let handshake = tokio::time::timeout(
        IPC_PROBE_TIMEOUT,
        AuthenticatedClientChannel::handshake(conn, &creds),
    )
    .await;
    let Ok(Ok(mut chan)) = handshake else {
        return DesktopIpcProbe {
            reachable: true,
            paired: false,
            locked: None,
            unlocked_vault_count: 0,
            desktop_protocol_version: None,
            desktop_app_version: None,
        };
    };

    let status_res =
        tokio::time::timeout(IPC_PROBE_TIMEOUT, chan.request(1, &IpcRequest::Status)).await;
    chan.close();

    match status_res {
        Ok(Ok(env)) => match env.payload {
            IpcResponse::Status {
                locked,
                unlocked_vault_ids,
                protocol_version,
                app_version,
            } => DesktopIpcProbe {
                reachable: true,
                paired: true,
                locked: Some(locked),
                unlocked_vault_count: unlocked_vault_ids.len(),
                desktop_protocol_version: Some(protocol_version),
                desktop_app_version: Some(app_version),
            },
            _ => DesktopIpcProbe {
                reachable: true,
                paired: true,
                locked: None,
                unlocked_vault_count: 0,
                desktop_protocol_version: None,
                desktop_app_version: None,
            },
        },
        _ => DesktopIpcProbe {
            reachable: true,
            paired: true,
            locked: None,
            unlocked_vault_count: 0,
            desktop_protocol_version: None,
            desktop_app_version: None,
        },
    }
}

/// Attempt to connect an authenticated X-Wing IPC session to the running desktop app,
/// running interactive SAS pairing if the desktop app is reachable and this CLI is unpaired.
pub async fn connect_desktop_ipc(
    allow_pair: bool,
) -> Result<Option<AuthenticatedClientChannel>, CliError> {
    let Ok(endpoint) = default_ipc_endpoint() else {
        return Ok(None);
    };

    connect_desktop_ipc_at(&endpoint, allow_pair).await
}

/// Attempt an authenticated X-Wing IPC connection against a specific [`IpcEndpoint`].
pub async fn connect_desktop_ipc_at(
    endpoint: &IpcEndpoint,
    allow_pair: bool,
) -> Result<Option<AuthenticatedClientChannel>, CliError> {
    let conn = match tokio::time::timeout(IPC_PROBE_TIMEOUT, IpcConnection::connect(endpoint)).await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(_)) | Err(_) => return Ok(None),
    };

    let mut pair_conn = if let Some(creds) = load_cli_ipc_credentials()? {
        match AuthenticatedClientChannel::handshake(conn, &creds).await {
            Ok(channel) => return Ok(Some(channel)),
            Err(IpcTransportError::Protocol(basepass_ipc::IpcError::RemoteError {
                code: basepass_ipc::IpcErrorCode::NotPaired,
                ..
            })) if allow_pair => IpcConnection::connect(endpoint)
                .await
                .map_err(CliError::from_ipc)?,
            Err(err) => return Err(CliError::from_ipc(err)),
        }
    } else if !allow_pair {
        drop(conn);
        return Ok(None);
    } else {
        conn
    };

    let creds = pair_client_over_connection(&mut pair_conn, CLI_IPC_CLIENT_LABEL, |code| {
        eprintln!(
            "Confirm pairing code {code} in the BasePass desktop app to authorize `bp` CLI..."
        );
    })
    .await
    .map_err(CliError::from_ipc)?;
    drop(pair_conn);

    save_cli_ipc_credentials(&creds)?;
    let channel = AuthenticatedClientChannel::connect(endpoint, &creds)
        .await
        .map_err(CliError::from_ipc)?;
    Ok(Some(channel))
}

/// Request desktop unlock via authenticated X-Wing IPC (biometric first, passphrase fallback).
pub async fn ipc_unlock_desktop(
    channel: &mut AuthenticatedClientChannel,
) -> Result<Vec<Uuid>, CliError> {
    let bio_req = IpcRequest::Unlock {
        vault_id: None,
        method: UnlockMethod::Biometric {
            prompt: Some("Unlock BasePass vault for bp CLI".to_owned()),
        },
    };
    let resp = channel
        .request(1, &bio_req)
        .await
        .map_err(CliError::from_ipc)?;

    match resp.payload {
        IpcResponse::Unlocked { vault_ids } => Ok(vault_ids),
        IpcResponse::Error {
            code: basepass_ipc::IpcErrorCode::UserDenied,
            message,
        } => Err(CliError::auth(format!(
            "desktop unlock denied by user: {message}"
        ))),
        IpcResponse::Error { .. } => {
            // Fall back to passphrase unlock over the encrypted X-Wing session.
            let passphrase = resolve_master_password_for_cli("Master password:", true)?;
            let pw_req = IpcRequest::Unlock {
                vault_id: None,
                method: UnlockMethod::Passphrase { passphrase },
            };
            let pw_resp = channel
                .request(2, &pw_req)
                .await
                .map_err(CliError::from_ipc)?;
            match pw_resp.payload {
                IpcResponse::Unlocked { vault_ids } => Ok(vault_ids),
                IpcResponse::Error { code, message } => Err(CliError::new(
                    match code {
                        basepass_ipc::IpcErrorCode::VaultLocked
                        | basepass_ipc::IpcErrorCode::UserDenied
                        | basepass_ipc::IpcErrorCode::Unauthenticated => {
                            CliExitCode::VaultLockedOrAuth
                        }
                        basepass_ipc::IpcErrorCode::NotFound => CliExitCode::NotFound,
                        basepass_ipc::IpcErrorCode::PermissionDenied => {
                            CliExitCode::PlanOrPolicyDenied
                        }
                        _ => CliExitCode::ClipboardOrIpcUnavailable,
                    },
                    format!("desktop unlock failed ({code:?}): {message}"),
                )),
                other => Err(CliError::unavailable(format!(
                    "unexpected IPC unlock response: {other:?}"
                ))),
            }
        }
        other => Err(CliError::unavailable(format!(
            "unexpected IPC unlock response: {other:?}"
        ))),
    }
}

/// Request desktop lock via authenticated X-Wing IPC.
pub async fn ipc_lock_desktop(channel: &mut AuthenticatedClientChannel) -> Result<(), CliError> {
    let resp = channel
        .request(1, &IpcRequest::Lock { vault_id: None })
        .await
        .map_err(CliError::from_ipc)?;
    match resp.payload {
        IpcResponse::Locked => Ok(()),
        IpcResponse::Error { code, message } => Err(CliError::unavailable(format!(
            "desktop lock failed ({code:?}): {message}"
        ))),
        other => Err(CliError::unavailable(format!(
            "unexpected IPC lock response: {other:?}"
        ))),
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedIpcCreds {
    version: u8,
    client_id: Uuid,
    label: String,
    pairing_key_b64: String,
    server_ek_fingerprint_b64: String,
}

impl Drop for PersistedIpcCreds {
    fn drop(&mut self) {
        self.pairing_key_b64.zeroize();
    }
}

fn cli_ipc_credentials_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("basepass").join(CLI_IPC_PAIRING_FILENAME))
}

fn load_cli_ipc_credentials() -> Result<Option<ClientCredentials>, CliError> {
    let Some(path) = cli_ipc_credentials_path() else {
        return Ok(None);
    };
    if !path.is_file() {
        return Ok(None);
    }

    let raw = Zeroizing::new(fs::read_to_string(&path).map_err(|err| {
        CliError::unavailable(format!(
            "failed reading CLI IPC pairing file '{}': {err}",
            path.display()
        ))
    })?);
    let persisted: PersistedIpcCreds = serde_json::from_str(&raw).map_err(|err| {
        CliError::unavailable(format!("invalid CLI IPC pairing credentials: {err}"))
    })?;
    if persisted.version != 1 {
        return Ok(None);
    }

    let key_bytes = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(persisted.pairing_key_b64.trim())
            .map_err(|_| CliError::unavailable("invalid pairing_key encoding"))?,
    );
    let key_arr: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CliError::unavailable("pairing_key must be 32 bytes"))?;

    let fp_bytes = STANDARD_NO_PAD
        .decode(persisted.server_ek_fingerprint_b64.trim())
        .map_err(|_| CliError::unavailable("invalid server_ek_fingerprint encoding"))?;
    let fp_arr: [u8; 32] = fp_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CliError::unavailable("server_ek_fingerprint must be 32 bytes"))?;

    Ok(Some(ClientCredentials {
        client_id: persisted.client_id,
        label: persisted.label.clone(),
        pairing_key: PairingKey::from_bytes(key_arr),
        server_ek_fingerprint: fp_arr,
    }))
}

fn save_cli_ipc_credentials(creds: &ClientCredentials) -> Result<(), CliError> {
    let Some(path) = cli_ipc_credentials_path() else {
        return Err(CliError::unavailable(
            "could not determine config directory for CLI IPC pairing credentials",
        ));
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::unavailable(format!(
                "failed creating config dir '{}': {err}",
                parent.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let persisted = PersistedIpcCreds {
        version: 1,
        client_id: creds.client_id,
        label: creds.label.clone(),
        pairing_key_b64: STANDARD_NO_PAD.encode(creds.pairing_key.expose_bytes()),
        server_ek_fingerprint_b64: STANDARD_NO_PAD.encode(creds.server_ek_fingerprint),
    };
    let json = Zeroizing::new(serde_json::to_string_pretty(&persisted).map_err(|err| {
        CliError::unavailable(format!("failed serializing CLI IPC pairing creds: {err}"))
    })?);

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)
        .map_err(|err| {
            CliError::unavailable(format!(
                "failed writing CLI IPC pairing file '{}': {err}",
                path.display()
            ))
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(json.as_bytes()).map_err(|err| {
        CliError::unavailable(format!(
            "failed flushing CLI IPC pairing file '{}': {err}",
            path.display()
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bp_session_token_roundtrip_and_expiry() {
        let pw = secret_string("correct-horse-battery-staple".to_owned());
        let vault_path = PathBuf::from("/tmp/personal.db");
        let now = 1_767_052_800u64;

        let token =
            encode_bp_session_token(&pw, Some(&vault_path), now, DEFAULT_SESSION_TTL_SECS).unwrap();
        assert!(token.expose_secret().starts_with(BP_SESSION_PREFIX));
        // Never emit raw plaintext password unencoded in token prefix.
        assert!(
            !token
                .expose_secret()
                .contains("correct-horse-battery-staple")
        );

        let decoded = decode_bp_session_token(&token, now + 60).unwrap();
        assert_eq!(
            decoded.password.expose_secret(),
            "correct-horse-battery-staple"
        );
        assert_eq!(decoded.vault_path.as_deref(), Some(vault_path.as_path()));
        assert_eq!(decoded.expires_at_unix_secs, now + DEFAULT_SESSION_TTL_SECS);

        // Expired token must fail closed with VaultLockedOrAuth.
        let expired = decode_bp_session_token(&token, now + DEFAULT_SESSION_TTL_SECS)
            .err()
            .expect("expired session token must fail");
        assert_eq!(expired.exit_code, CliExitCode::VaultLockedOrAuth);

        // Malformed token must fail closed with VaultLockedOrAuth.
        let bad = decode_bp_session_token(&secret_string("not-a-token".to_owned()), now)
            .err()
            .expect("invalid prefix must fail");
        assert_eq!(bad.exit_code, CliExitCode::VaultLockedOrAuth);
    }

    #[test]
    fn resolve_vault_path_prefers_explicit_path() {
        let explicit = PathBuf::from("/var/tmp/my-vault.db");
        let resolved = resolve_vault_path(Some(&explicit)).unwrap();
        assert_eq!(resolved, explicit);

        let empty_err = resolve_vault_path(Some(Path::new(""))).unwrap_err();
        assert_eq!(empty_err.exit_code, CliExitCode::UsageOrValidation);
    }
}
