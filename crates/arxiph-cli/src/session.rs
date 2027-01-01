// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault path resolution, ephemeral `CX_SESSION` env token codec, desktop X-Wing IPC client,
//! interactive masked prompts, and terminal styling helpers for `arx`.
//!
//! ## Ephemeral session rule (Wave 3 Owner Ruling #3)
//! `arx unlock` without IPC emits **only** an ephemeral `CX_SESSION` environment token (`--raw`).
//! No session file is ever written to disk.

use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_crypto::secret::{
    ExposeSecret, SecretString, secret_string, serde_helpers as secret_serde,
};
use arxiph_crypto::{ItemKey, ItemType, SealedPayload, XCHACHA20_NONCE_LEN, open_item, seal_item};
use arxiph_ipc::{
    ClientCredentials, IpcRequest, IpcResponse, ItemPayload as IpcItemPayload, ItemQueryFilter,
    ItemSummary as IpcItemSummary, UnlockMethod,
};
use arxiph_platform::ipc::{
    AuthenticatedClientChannel, CLI_PAIRING_FILENAME, IpcConnection, IpcEndpoint,
    IpcTransportError, PairedCredentialFile, default_ipc_endpoint, pair_client_over_connection,
};
use arxiph_store::{
    ArxiphVault, PrivateBaseProjectConfig, VaultOpenOptions, VaultProfile, VaultStore as _,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use inquire::{Confirm, Password, PasswordDisplayMode, Text};
use owo_colors::OwoColorize as _;
use privatebase::sync_engine::{
    InMemoryKeystore, Keystore, LocalDbKey, OsKeystore, WrappedLocalKey,
};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::exit::{CliError, CliExitCode};

/// Environment variable holding an ephemeral `arx unlock --no-ipc --raw` session token.
pub const ENV_CX_SESSION: &str = "CX_SESSION";

/// Environment variable supplying a master password for non-interactive CLI access.
pub const ENV_MASTER_PASSWORD: &str = "ARXIPH_MASTER_PASSWORD";

/// Environment variable disabling interactive TTY prompts (`1`, `true`, or `yes`).
pub const ENV_NON_INTERACTIVE: &str = "ARXIPH_NON_INTERACTIVE";

/// Environment variable overriding the default local Arxiph vault database path.
pub const ENV_VAULT_PATH: &str = "ARXIPH_VAULT_PATH";

/// Environment variable overriding the keystore backend (`memory` / `in-memory-test` uses
/// an ephemeral in-memory keystore and never touches the OS login/iCloud Keychain).
pub const ENV_ARXIPH_KEYSTORE: &str = "ARXIPH_KEYSTORE";

/// Private Base quickstart keystore override (`in-memory-test` for headless CI and tests).
pub const ENV_PB_QUICKSTART_KEYSTORE: &str = "PRIVATEBASE_QUICKSTART_KEYSTORE";

/// Prefix identifying version-2 AEAD-sealed ephemeral `CX_SESSION` tokens (`XChaCha20-Poly1305`
/// with a per-session key stored in the OS keystore or in-memory test keystore).
pub const CX_SESSION_PREFIX: &str = "cx_sess_v2.";

/// OS keystore service identifier isolating ephemeral CLI session keys.
pub const CX_SESSION_KEYSTORE_SERVICE: &str = "com.arxiph.cli-session";

/// Canonical label identifying CLI session token AEAD domain separation (`W10-LABELS`).
pub const CX_SESSION_TOKEN_DOMAIN_LABEL: &str = "Arxiph v1 cli-session-token";

/// Fixed domain UUID derived deterministically from [`CX_SESSION_TOKEN_DOMAIN_LABEL`] for
/// binding CLI session AEAD AAD separately from vault item ciphertexts.
const CX_SESSION_DOMAIN_UUID: Uuid = Uuid::from_bytes([
    0x63, 0x78, 0x73, 0x65, 0x73, 0x73, 0x76, 0x32, 0x63, 0x69, 0x70, 0x68, 0x61, 0x72, 0x78, 0x01,
]);

/// Default lifetime of an ephemeral `CX_SESSION` token (30 minutes).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 1_800;

/// Default owner-only Unix file permission mode (`0600`) for secret output files.
pub const DEFAULT_SECRET_FILE_MODE: u32 = 0o600;

/// Timeout applied when probing desktop IPC socket reachability so `arx` never hangs.
const IPC_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Default human-readable client label shown in the desktop IPC pairing approval modal.
const CLI_IPC_CLIENT_LABEL: &str = "Arxiph CLI (arx)";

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

/// Return `true` when interactive terminal prompting is possible (`stdin` and `stderr` are both
/// TTYs and `ARXIPH_NON_INTERACTIVE` is not set to a truthy value).
#[must_use]
pub fn stdin_is_interactive() -> bool {
    if let Ok(raw) = std::env::var(ENV_NON_INTERACTIVE) {
        let trimmed = raw.trim();
        if trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
        {
            return false;
        }
    }
    io::stdin().is_terminal() && io::stderr().is_terminal()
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

/// Resolve the vault database path from `--vault`, `ARXIPH_VAULT_PATH`, or OS data directory.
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
        CliError::general("could not determine default Arxiph data directory; pass --vault <PATH>")
    })?;

    Ok(base_dir
        .join(arxiph_platform::ARXIPH_DATA_DIR)
        .join(arxiph_platform::PERSONAL_DB_FILENAME))
}

/// Decoded contents of an ephemeral `CX_SESSION` environment token (strictly in RAM).
#[derive(Clone)]
pub struct DecodedSession {
    pub vault_path: Option<PathBuf>,
    pub password: SecretString,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct CxSessionPayload {
    v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<String>,
    #[serde(with = "secret_serde::secret_string")]
    secret: SecretString,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct CxSessionEnvelopeV2 {
    v: u8,
    slot_id: Uuid,
    wrapped_key: WrappedLocalKey,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Return `true` when environment configuration selects an ephemeral in-memory keystore
/// (`ARXIPH_KEYSTORE=memory` or `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test`) so tests
/// and headless automation never touch the OS login/iCloud Keychain.
#[must_use]
pub fn use_in_memory_keystore() -> bool {
    match arxiph_platform::unlock::keystore_selection_from_env() {
        arxiph_platform::unlock::KeystoreSelection::Memory => return true,
        arxiph_platform::unlock::KeystoreSelection::ThrowawayFile(_) => return false,
        arxiph_platform::unlock::KeystoreSelection::OsDefault => {}
    }
    if let Ok(raw) = std::env::var(ENV_ARXIPH_KEYSTORE)
        && raw.trim().eq_ignore_ascii_case("in-memory-test")
    {
        return true;
    }
    if let Ok(raw) = std::env::var(ENV_PB_QUICKSTART_KEYSTORE)
        && raw.trim().eq_ignore_ascii_case("in-memory-test")
    {
        return true;
    }
    false
}

/// Build [`privatebase::Options`] populated from [`PrivateBaseProjectConfig::from_env`] and
/// honoring [`ENV_ARXIPH_KEYSTORE`] (`memory` or `throwaway:<path>`) and
/// [`ENV_PB_QUICKSTART_KEYSTORE`].
#[must_use]
pub fn default_privatebase_options() -> privatebase::Options {
    let cfg = PrivateBaseProjectConfig::from_env();
    let mut opts = cfg.apply_to_privatebase_options(privatebase::Options::new());
    if use_in_memory_keystore() {
        opts = opts.keystore(privatebase::QuickstartKeystore::InMemoryTest);
    } else {
        let ks = arxiph_platform::unlock::resolve_quickstart_keystore(CX_SESSION_KEYSTORE_SERVICE);
        if !matches!(ks, privatebase::QuickstartKeystore::OsDefault) {
            opts = opts.keystore(ks);
        }
    }
    opts
}

fn process_memory_session_keystore() -> &'static InMemoryKeystore {
    static MEMORY_KS: OnceLock<InMemoryKeystore> = OnceLock::new();
    MEMORY_KS.get_or_init(InMemoryKeystore::new)
}

fn cx_session_slot_name(slot_id: Uuid) -> String {
    format!("cx-session-{}", slot_id.simple())
}

fn with_default_session_keystore<T>(
    f: impl FnOnce(&dyn Keystore) -> Result<T, CliError>,
) -> Result<T, CliError> {
    if use_in_memory_keystore() {
        return f(process_memory_session_keystore());
    }
    match arxiph_platform::unlock::resolve_override_keystore(CX_SESSION_KEYSTORE_SERVICE) {
        Ok(Some(ks)) => f(ks.as_ref()),
        Ok(None) => {
            let ks = OsKeystore::new(CX_SESSION_KEYSTORE_SERVICE);
            f(&ks)
        }
        Err(detail) => Err(CliError::auth(detail)),
    }
}

/// Encode an AEAD-sealed ephemeral `CX_SESSION` token (`cx_sess_v2.<b64>`, never written to disk).
///
/// Seals the session payload under a fresh random 256-bit ephemeral key using `XChaCha20-Poly1305`
/// and stores that ephemeral key in the OS keystore (or process-local `InMemoryKeystore` when
/// `ARXIPH_KEYSTORE=memory` / `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test` is set).
pub fn encode_cx_session_token(
    password: &SecretString,
    vault_path: Option<&Path>,
    now_secs: u64,
    ttl_secs: u64,
) -> Result<SecretString, CliError> {
    with_default_session_keystore(|ks| {
        encode_cx_session_token_with_keystore(password, vault_path, now_secs, ttl_secs, ks)
    })
}

/// Hermetic variant of [`encode_cx_session_token`] accepting an explicit [`Keystore`].
pub fn encode_cx_session_token_with_keystore(
    password: &SecretString,
    vault_path: Option<&Path>,
    now_secs: u64,
    ttl_secs: u64,
    keystore: &dyn Keystore,
) -> Result<SecretString, CliError> {
    if ttl_secs == 0 {
        return Err(CliError::usage("session TTL must be greater than zero"));
    }

    let mut slot_bytes = [0u8; 16];
    getrandom::fill(&mut slot_bytes)
        .map_err(|err| CliError::general(format!("OS CSPRNG unavailable: {err}")))?;
    let slot_id = Uuid::from_bytes(slot_bytes);
    slot_bytes.zeroize();
    let slot_name = cx_session_slot_name(slot_id);

    let mut key_bytes = [0u8; 32];
    getrandom::fill(&mut key_bytes)
        .map_err(|err| CliError::general(format!("OS CSPRNG unavailable: {err}")))?;
    let local_key = LocalDbKey::from_bytes(key_bytes);
    let item_key = ItemKey::from_bytes(key_bytes);
    key_bytes.zeroize();

    let wrapped_key = keystore.wrap_key(&slot_name, &local_key).map_err(|err| {
        CliError::auth(format!(
            "failed storing ephemeral CLI session key in keystore: {err}"
        ))
    })?;

    let payload = CxSessionPayload {
        v: 2,
        vault: vault_path.map(|p| p.to_string_lossy().into_owned()),
        secret: password.clone(),
        issued_at_unix_secs: now_secs,
        expires_at_unix_secs: now_secs.saturating_add(ttl_secs),
    };

    let mut json_buf = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *json_buf, &payload)
        .map_err(|err| CliError::general(format!("failed encoding session payload: {err}")))?;

    let sealed = seal_item(
        &item_key,
        CX_SESSION_DOMAIN_UUID,
        slot_id,
        ItemType::SecureNote,
        2,
        json_buf.as_slice(),
    )
    .map_err(|err| CliError::general(format!("failed sealing session token: {err}")))?;

    let envelope = CxSessionEnvelopeV2 {
        v: 2,
        slot_id,
        wrapped_key,
        nonce_b64: URL_SAFE_NO_PAD.encode(sealed.nonce),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(&sealed.ciphertext),
    };

    let env_json = serde_json::to_vec(&envelope)
        .map_err(|err| CliError::general(format!("failed encoding session envelope: {err}")))?;
    let encoded = URL_SAFE_NO_PAD.encode(&env_json);
    let mut token = Zeroizing::new(String::with_capacity(
        CX_SESSION_PREFIX.len() + encoded.len(),
    ));
    token.push_str(CX_SESSION_PREFIX);
    token.push_str(&encoded);
    Ok(secret_string(std::mem::take(&mut *token)))
}

/// Decode, authenticate, and validate expiry of an AEAD-sealed `CX_SESSION` token.
pub fn decode_cx_session_token(
    raw: &SecretString,
    now_secs: u64,
) -> Result<DecodedSession, CliError> {
    with_default_session_keystore(|ks| decode_cx_session_token_with_keystore(raw, now_secs, ks))
}

/// Hermetic variant of [`decode_cx_session_token`] accepting an explicit [`Keystore`].
pub fn decode_cx_session_token_with_keystore(
    raw: &SecretString,
    now_secs: u64,
    keystore: &dyn Keystore,
) -> Result<DecodedSession, CliError> {
    let envelope = parse_cx_session_envelope(raw)?;
    let expected_slot = cx_session_slot_name(envelope.slot_id);
    if envelope.wrapped_key.key_slot != expected_slot {
        return Err(CliError::auth(
            "invalid CX_SESSION keystore slot binding; run `arx unlock --no-ipc --raw`",
        ));
    }

    let local_key = keystore.unwrap_key(&envelope.wrapped_key).map_err(|_| {
        CliError::auth(
            "CX_SESSION key is missing, revoked, or unavailable in keystore; run `arx unlock --no-ipc --raw`",
        )
    })?;
    let item_key = ItemKey::from_bytes(*local_key.as_bytes());

    let nonce_vec = URL_SAFE_NO_PAD.decode(&envelope.nonce_b64).map_err(|_| {
        CliError::auth("malformed CX_SESSION nonce encoding; run `arx unlock --no-ipc --raw`")
    })?;
    let nonce: [u8; XCHACHA20_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        CliError::auth("invalid CX_SESSION nonce length; run `arx unlock --no-ipc --raw`")
    })?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| {
            CliError::auth(
                "malformed CX_SESSION ciphertext encoding; run `arx unlock --no-ipc --raw`",
            )
        })?;

    let sealed = SealedPayload { nonce, ciphertext };
    let plaintext = open_item(
        &item_key,
        CX_SESSION_DOMAIN_UUID,
        envelope.slot_id,
        ItemType::SecureNote,
        2,
        &sealed,
    )
    .map_err(|_| {
        CliError::auth(
            "CX_SESSION authentication failed or token was tampered with; run `arx unlock --no-ipc --raw`",
        )
    })?;

    let payload: CxSessionPayload =
        serde_json::from_slice(plaintext.expose_secret()).map_err(|_| {
            CliError::auth("corrupted CX_SESSION token payload; run `arx unlock --no-ipc --raw`")
        })?;

    if payload.v != 2 {
        return Err(CliError::auth(format!(
            "unsupported CX_SESSION token version {}",
            payload.v
        )));
    }
    if now_secs >= payload.expires_at_unix_secs {
        // Best-effort purge of expired ephemeral key from the keystore.
        let _ = keystore.delete_key(&expected_slot);
        return Err(CliError::auth(
            "CX_SESSION token has expired; run `arx unlock --no-ipc --raw` to renew",
        ));
    }

    Ok(DecodedSession {
        vault_path: payload.vault.map(PathBuf::from),
        password: payload.secret,
        issued_at_unix_secs: payload.issued_at_unix_secs,
        expires_at_unix_secs: payload.expires_at_unix_secs,
    })
}

/// Immediately delete the ephemeral keystore entry backing `raw` (called by `arx lock`).
///
/// Safe to call with malformed or already-deleted tokens: returns `Ok(true)` if a slot was
/// parsed and deleted from the keystore, or `Ok(false)` if `raw` was not a valid v2 token.
pub fn revoke_cx_session_token(raw: &SecretString) -> Result<bool, CliError> {
    with_default_session_keystore(|ks| revoke_cx_session_token_with_keystore(raw, ks))
}

/// Hermetic variant of [`revoke_cx_session_token`] accepting an explicit [`Keystore`].
pub fn revoke_cx_session_token_with_keystore(
    raw: &SecretString,
    keystore: &dyn Keystore,
) -> Result<bool, CliError> {
    let Ok(envelope) = parse_cx_session_envelope(raw) else {
        return Ok(false);
    };
    let slot_name = cx_session_slot_name(envelope.slot_id);
    let _ = keystore.delete_key(&slot_name);
    Ok(true)
}

fn parse_cx_session_envelope(raw: &SecretString) -> Result<CxSessionEnvelopeV2, CliError> {
    let trimmed = raw.expose_secret().trim();
    let Some(b64) = trimmed.strip_prefix(CX_SESSION_PREFIX) else {
        return Err(CliError::auth(
            "invalid CX_SESSION token format; run `arx unlock --no-ipc --raw` to obtain a fresh sealed token",
        ));
    };

    let decoded_bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
        CliError::auth("malformed CX_SESSION token encoding; run `arx unlock --no-ipc --raw`")
    })?;

    let envelope: CxSessionEnvelopeV2 = serde_json::from_slice(&decoded_bytes).map_err(|_| {
        CliError::auth("corrupted CX_SESSION token envelope; run `arx unlock --no-ipc --raw`")
    })?;

    if envelope.v != 2 {
        return Err(CliError::auth(format!(
            "unsupported CX_SESSION envelope version {}",
            envelope.v
        )));
    }
    Ok(envelope)
}

/// Resolve a master password from `CX_SESSION`, `ARXIPH_MASTER_PASSWORD`, or an interactive
/// `inquire` zero-echo masked prompt when stdin is a TTY.
pub fn resolve_master_password_for_cli(
    prompt_message: &str,
    allow_prompt: bool,
) -> Result<SecretString, CliError> {
    if let Ok(raw_session) = std::env::var(ENV_CX_SESSION)
        && !raw_session.trim().is_empty()
    {
        let token = secret_string(raw_session);
        let decoded = decode_cx_session_token(&token, now_unix_secs())?;
        return Ok(decoded.password);
    }

    if let Ok(raw_pw) = std::env::var(ENV_MASTER_PASSWORD)
        && !raw_pw.is_empty()
    {
        return Ok(secret_string(raw_pw));
    }

    if allow_prompt && stdin_is_interactive() {
        return prompt_masked_secret(prompt_message);
    }

    Err(CliError::auth(format!(
        "vault is locked; run `arx unlock` interactively or set {ENV_CX_SESSION} / {ENV_MASTER_PASSWORD}"
    )))
}

/// Prompt interactively for a secret with zero-echo masking via `inquire`.
pub fn prompt_masked_secret(message: &str) -> Result<SecretString, CliError> {
    if !stdin_is_interactive() {
        return Err(CliError::auth(
            "interactive secret prompt requires a terminal (TTY); pass --password-stdin or set CX_SESSION / ARXIPH_MASTER_PASSWORD",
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
    if !stdin_is_interactive() {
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

/// Prompt interactively for a yes/no confirmation via `inquire::Confirm`.
pub fn prompt_confirm(message: &str, default: bool) -> Result<bool, CliError> {
    if !stdin_is_interactive() {
        return Err(CliError::usage(format!(
            "interactive confirmation ({message}) requires a terminal (TTY); pass --yes to confirm"
        )));
    }
    Confirm::new(message)
        .with_default(default)
        .prompt()
        .map_err(|err| CliError::usage(format!("confirmation prompt canceled or failed: {err}")))
}

/// Parse an octal Unix file permission mode string (e.g. `"0600"` or `"600"`).
pub fn parse_octal_file_mode(raw: &str) -> Result<u32, CliError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 4 {
        return Err(CliError::usage(format!(
            "invalid octal file mode '{raw}'; expected 3 or 4 octal digits such as 0600"
        )));
    }
    let mode = u32::from_str_radix(stripped, 8).map_err(|_| {
        CliError::usage(format!(
            "invalid octal file mode '{raw}'; expected octal digits 0-7 (e.g. 0600)"
        ))
    })?;
    if mode > 0o777 {
        return Err(CliError::usage(format!(
            "file mode '{raw}' exceeds maximum permission bits 0777"
        )));
    }
    Ok(mode)
}

/// Atomically write `bytes` to `path` using a sibling temporary file and owner-only permissions
/// (`0o600` by default on Unix). Refuses symlinks and directories and cleans up temporary files
/// on any write or rename error so zero partial secret files remain on disk.
pub fn write_secret_file_atomic(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), CliError> {
    if path.as_os_str().is_empty() {
        return Err(CliError::usage("output file path must not be empty"));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::usage(format!(
                "refusing to write secrets through symlink '{}'",
                path.display()
            )));
        }
        if meta.is_dir() {
            return Err(CliError::usage(format!(
                "output path '{}' is a directory",
                path.display()
            )));
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::general(format!(
                "failed creating parent directory '{}': {err}",
                parent.display()
            ))
        })?;
    }

    let mut suffix_bytes = [0u8; 8];
    getrandom::fill(&mut suffix_bytes)
        .map_err(|err| CliError::general(format!("OS CSPRNG unavailable: {err}")))?;
    let tmp_name = format!(".cx-tmp-{}", hex::encode(suffix_bytes));
    let tmp_path = parent.join(tmp_name);

    let mode = unix_mode.unwrap_or(DEFAULT_SECRET_FILE_MODE);
    #[cfg(not(unix))]
    let _ = mode;

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(mode);
    }

    let mut file = open_opts.open(&tmp_path).map_err(|err| {
        CliError::general(format!(
            "failed creating temporary output file '{}': {err}",
            tmp_path.display()
        ))
    })?;

    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::general(format!(
            "failed writing output file '{}': {err}",
            path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::general(format!(
            "failed finalizing output file '{}': {err}",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| {
            CliError::general(format!(
                "failed setting permissions {:04o} on '{}': {err}",
                mode,
                path.display()
            ))
        })?;
    }

    Ok(())
}

/// Read a single secret value from piped stdin into a [`SecretString`], trimming trailing line
/// endings. Fails fast if stdin is an interactive terminal (TTY) so `--password-stdin` never hangs.
pub fn read_secret_from_stdin() -> Result<SecretString, CliError> {
    if io::stdin().is_terminal() {
        return Err(CliError::usage(
            "cannot read secret from stdin when stdin is an interactive terminal (TTY); pipe input or omit --password-stdin",
        ));
    }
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

/// When `vault` has no unlock method (a fresh, joined, or legacy keystore-only vault), create
/// its master password from `CX_SESSION` / `ARXIPH_MASTER_PASSWORD` or an interactive prompt
/// (entered twice). Returns the new password, or `None` when one already existed.
///
/// A vault without an unlock method is never usable: without a password source this fails.
pub fn ensure_master_password_configured(
    vault: &ArxiphVault,
    allow_prompt: bool,
) -> Result<Option<SecretString>, CliError> {
    if !vault.requires_unlock_method_setup() {
        return Ok(None);
    }
    let password = if let Ok(pw) = resolve_master_password_for_cli("", false) {
        pw
    } else if allow_prompt && stdin_is_interactive() {
        let first = prompt_masked_secret("Create a master password for this vault:")?;
        let confirm = prompt_masked_secret("Confirm master password:")?;
        if first.expose_secret() != confirm.expose_secret() {
            return Err(CliError::usage("master passwords do not match"));
        }
        first
    } else {
        return Err(CliError::from_store(
            arxiph_store::StoreError::UnlockMethodNotConfigured,
        ));
    };
    vault
        .configure_master_password(&password, privatebase::KdfProfile::platform_default())
        .map_err(|err| CliError::auth(format!("failed to create master password: {err}")))?;
    Ok(Some(password))
}

/// Open a local [`ArxiphVault`] at `vault_path` and unlock it if locked.
pub async fn open_and_unlock_vault(
    vault_path: &Path,
    allow_prompt: bool,
) -> Result<ArxiphVault, CliError> {
    let vault_name = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("personal")
        .to_owned();

    let options = VaultOpenOptions::new(vault_name)
        .with_profile(VaultProfile::platform_default())
        .with_privatebase_options(default_privatebase_options());

    let vault = ArxiphVault::open(vault_path, options)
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

    if let Err(err) = ensure_master_password_configured(&vault, allow_prompt) {
        vault.close().await;
        return Err(err);
    }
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

/// Probe whether the Arxiph desktop app's local IPC socket/pipe is listening, and query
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
            Err(IpcTransportError::Protocol(arxiph_ipc::IpcError::RemoteError {
                code: arxiph_ipc::IpcErrorCode::NotPaired,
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
            "Confirm pairing code {code} in the Arxiph desktop app to authorize `arx` CLI..."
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
            prompt: Some("Unlock Arxiph vault for arx CLI".to_owned()),
        },
    };
    let resp = channel
        .request(1, &bio_req)
        .await
        .map_err(CliError::from_ipc)?;

    match resp.payload {
        IpcResponse::Unlocked { vault_ids } => Ok(vault_ids),
        IpcResponse::Error {
            code: arxiph_ipc::IpcErrorCode::UserDenied,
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
                        arxiph_ipc::IpcErrorCode::VaultLocked
                        | arxiph_ipc::IpcErrorCode::UserDenied
                        | arxiph_ipc::IpcErrorCode::Unauthenticated => {
                            CliExitCode::VaultLockedOrAuth
                        }
                        arxiph_ipc::IpcErrorCode::NotFound => CliExitCode::NotFound,
                        arxiph_ipc::IpcErrorCode::PermissionDenied => {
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

fn load_cli_ipc_credentials() -> Result<Option<ClientCredentials>, CliError> {
    let store =
        PairedCredentialFile::default_for(CLI_PAIRING_FILENAME).map_err(CliError::from_ipc)?;
    store.load().map_err(CliError::from_ipc)
}

fn save_cli_ipc_credentials(creds: &ClientCredentials) -> Result<(), CliError> {
    let store =
        PairedCredentialFile::default_for(CLI_PAIRING_FILENAME).map_err(CliError::from_ipc)?;
    store.save(creds).map_err(CliError::from_ipc)
}

/// Try querying items from the running Arxiph desktop app over authenticated X-Wing IPC.
///
/// Returns `Ok(Some((vault_id, items)))` when desktop IPC is reachable, paired, and unlocked.
/// Returns `Ok(None)` when desktop IPC is unavailable, unpaired, or locked so callers can
/// seamlessly fall back to opening the local SQLite vault.
pub async fn try_ipc_item_query(
    filter: ItemQueryFilter,
) -> Result<Option<(Uuid, Vec<IpcItemSummary>)>, CliError> {
    let Ok(Some(mut channel)) = connect_desktop_ipc(false).await else {
        return Ok(None);
    };

    let vault_id = match channel.request(1, &IpcRequest::Status).await {
        Ok(env) => match env.payload {
            IpcResponse::Status {
                locked: false,
                unlocked_vault_ids,
                ..
            } => unlocked_vault_ids.first().copied(),
            _ => None,
        },
        Err(_) => None,
    };

    let Some(vault_id) = vault_id else {
        channel.close();
        return Ok(None);
    };

    let query_res = channel
        .request(
            2,
            &IpcRequest::ItemQuery {
                vault_id: Some(vault_id),
                filter,
            },
        )
        .await;
    channel.close();

    match query_res {
        Ok(env) => match env.payload {
            IpcResponse::ItemQueryResult { items } => Ok(Some((vault_id, items))),
            _ => Ok(None),
        },
        Err(_) => Ok(None),
    }
}

/// Try fetching a single item from the running Arxiph desktop app over authenticated X-Wing IPC.
///
/// Returns `Ok(None)` when desktop IPC is unreachable, unpaired, or locked so callers can fall
/// back cleanly to local vault unlock.
pub async fn try_ipc_item_get(
    vault_id: Uuid,
    item_id: Uuid,
    include_secrets: bool,
    seat_id: Option<String>,
) -> Result<Option<IpcItemPayload>, CliError> {
    let Ok(Some(mut channel)) = connect_desktop_ipc(false).await else {
        return Ok(None);
    };

    let resp = channel
        .request(
            1,
            &IpcRequest::ItemGet {
                vault_id,
                item_id,
                include_secrets,
                seat_id,
            },
        )
        .await;
    channel.close();

    match resp {
        Ok(env) => match env.payload {
            IpcResponse::ItemDetail { item } => Ok(Some(item)),
            IpcResponse::Error {
                code: arxiph_ipc::IpcErrorCode::NotFound,
                message,
            } => Err(CliError::not_found(message)),
            IpcResponse::Error {
                code: arxiph_ipc::IpcErrorCode::PermissionDenied,
                message,
            } => Err(CliError::new(CliExitCode::PlanOrPolicyDenied, message)),
            _ => Ok(None),
        },
        Err(_) => Ok(None),
    }
}

/// Try computing a live TOTP code through the running Arxiph desktop app over X-Wing IPC.
pub async fn try_ipc_totp_code(
    vault_id: Uuid,
    item_id: Uuid,
    seat_id: Option<String>,
) -> Result<Option<(SecretString, u32, u32)>, CliError> {
    let Ok(Some(mut channel)) = connect_desktop_ipc(false).await else {
        return Ok(None);
    };

    let resp = channel
        .request(
            1,
            &IpcRequest::TotpCode {
                vault_id,
                item_id,
                seat_id,
            },
        )
        .await;
    channel.close();

    match resp {
        Ok(env) => match env.payload {
            IpcResponse::TotpCode {
                code,
                remaining_secs,
                period_secs,
            } => Ok(Some((code, remaining_secs, period_secs))),
            IpcResponse::Error {
                code: arxiph_ipc::IpcErrorCode::PermissionDenied,
                message,
            } => Err(CliError::new(CliExitCode::PlanOrPolicyDenied, message)),
            _ => Ok(None),
        },
        Err(_) => Ok(None),
    }
}

/// Delete any persisted CLI IPC pairing credentials file (never touches vault data).
pub fn delete_cli_ipc_credentials() -> Result<(), CliError> {
    let store =
        PairedCredentialFile::default_for(CLI_PAIRING_FILENAME).map_err(CliError::from_ipc)?;
    store.delete().map_err(CliError::from_ipc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cx_session_token_roundtrip_expiry_tamper_and_revocation() {
        let ks = InMemoryKeystore::new();
        let pw = secret_string("correct-horse-battery-staple".to_owned());
        let vault_path = PathBuf::from("/tmp/personal.db");
        let now = 1_767_052_800u64;

        let token = encode_cx_session_token_with_keystore(
            &pw,
            Some(&vault_path),
            now,
            DEFAULT_SESSION_TTL_SECS,
            &ks,
        )
        .unwrap();
        assert!(token.expose_secret().starts_with(CX_SESSION_PREFIX));
        // Sealed v2 token must NEVER contain plaintext password even after base64 decoding.
        let b64 = token
            .expose_secret()
            .strip_prefix(CX_SESSION_PREFIX)
            .unwrap();
        let raw_envelope = URL_SAFE_NO_PAD.decode(b64).unwrap();
        let raw_text = String::from_utf8_lossy(&raw_envelope);
        assert!(!raw_text.contains("correct-horse-battery-staple"));

        let decoded = decode_cx_session_token_with_keystore(&token, now + 60, &ks).unwrap();
        assert_eq!(
            decoded.password.expose_secret(),
            "correct-horse-battery-staple"
        );
        assert_eq!(decoded.vault_path.as_deref(), Some(vault_path.as_path()));
        assert_eq!(decoded.expires_at_unix_secs, now + DEFAULT_SESSION_TTL_SECS);

        // Wrong keystore cannot unwrap the sealed token.
        let other_ks = InMemoryKeystore::new();
        let wrong_ks = decode_cx_session_token_with_keystore(&token, now + 60, &other_ks)
            .err()
            .expect("wrong keystore must fail");
        assert_eq!(wrong_ks.exit_code, CliExitCode::VaultLockedOrAuth);

        // Revoking the session immediately invalidates the token even before expiry.
        assert!(revoke_cx_session_token_with_keystore(&token, &ks).unwrap());
        let revoked = decode_cx_session_token_with_keystore(&token, now + 60, &ks)
            .err()
            .expect("revoked session token must fail");
        assert_eq!(revoked.exit_code, CliExitCode::VaultLockedOrAuth);

        // Expired token must fail closed with VaultLockedOrAuth and purge its keystore slot.
        let exp_token = encode_cx_session_token_with_keystore(
            &pw,
            Some(&vault_path),
            now,
            DEFAULT_SESSION_TTL_SECS,
            &ks,
        )
        .unwrap();
        let expired =
            decode_cx_session_token_with_keystore(&exp_token, now + DEFAULT_SESSION_TTL_SECS, &ks)
                .err()
                .expect("expired session token must fail");
        assert_eq!(expired.exit_code, CliExitCode::VaultLockedOrAuth);

        // Malformed and legacy plaintext v1 tokens must fail closed with VaultLockedOrAuth.
        let bad = decode_cx_session_token_with_keystore(
            &secret_string("cx_sess_v1.e30".to_owned()),
            now,
            &ks,
        )
        .err()
        .expect("v1 plaintext token must fail");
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
