// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! iOS AutoFill & Passkey Credential Provider 30 MiB peak RSS simulator workload harness
//! (BP-32 / Seam W6-S4).
//!
//! Exercises the real Rune-free, `mcp`-free `arxiph-ffi` [`FfiVaultHandle`] hot path on
//! `aarch64-apple-ios-sim` (and macOS for local sanity checks):
//! - `seed`: opens a mobile-profile vault, configures a 19 MiB Argon2id master password
//!   (`KdfTargetProfile::MobileLowMemory`), seeds `--items` realistic login items (including TOTP)
//!   plus both post-quantum `ML-DSA-65` (`-49`) and classical `ES256` (`-7`) synced passkeys via
//!   pre-hashed 32-byte `clientDataHash`, then locks and closes cleanly.
//! - `autofill`: opens the seeded vault, unlocks via 19 MiB Argon2id master password, runs
//!   `lookup_for_uri`, `reveal_credential`, `generate_totp`, and pre-hashed `clientDataHash`
//!   WebAuthn registration + assertion ceremonies for BOTH `ML-DSA-65` (COSE `-49`) and `ES256`
//!   (COSE `-7`), then locks and closes cleanly.
//! - `save`: opens the seeded vault, unlocks via the same 19 MiB Argon2id master password, then
//!   runs the AutoFill save-password path (`save_login`: create a new login, then update its
//!   password), then locks and closes cleanly.
//! - `save-queued`: runs the light AutoFill extension save path (`queue_sealed_login_save`)
//!   without opening SQLite, touching Keychain, or running Argon2id — sealing two logins to
//!   `<db_path>.arxiph-pending-saves/` under `<db_path>.arxiph-save-pk`.
//!
//! Prints one machine-readable sentinel line (never printing passwords, TOTP codes, or key
//! material) and holds until `--hold-file` is removed (or a 15-second safety timeout) so the host
//! driver can sample Mach `proc_pid_rusage(RUSAGE_INFO_V4)`.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::hint::black_box;
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{SecretString, secret_bytes};
use arxiph_ffi::{
    FfiError, FfiPasskeyAssertionWithHashRequest, FfiPasskeyCreateWithHashRequest,
    FfiSaveLoginAction, FfiVaultHandle, has_pending_save_sealing_key, queue_sealed_login_save,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore};
use encrypted_sqlite::{
    EncryptedSqliteError, Keystore, KeystoreBackendKind, LocalDbKey, WrappedLocalKey,
};
#[cfg(feature = "sync")]
use privatebase::sync_engine::push_wake::Wake;
use privatebase::{Options, QuickstartKeystore};
use zeroize::{Zeroize as _, Zeroizing};

/// Hard iOS AutoFill & Passkey Credential Provider memory ceiling (30 MiB).
///
/// Apple's iOS Jetsam (`memorystatus`) daemon enforces `ri_lifetime_max_phys_footprint`
/// (`phys_footprint` <= 30.00 MiB = `31_457_280` bytes), which excludes clean read-only shared
/// dyld-cache pages counted in `ri_resident_size`. Both metrics are sampled and recorded by
/// `platforms/apple/Scripts/measure-autofill-rss.sh`.
pub const AUTOFILL_MEMORY_BUDGET_BYTES: u64 = 31_457_280;

const DEFAULT_ITEMS: u32 = 250;
const HOLD_POLL_INTERVAL: Duration = Duration::from_millis(50);
const HOLD_SAFETY_TIMEOUT: Duration = Duration::from_secs(15);
const ENV_BENCH_PASSWORD: &str = "ARXIPH_RSS_BENCH_PASSWORD";
const FALLBACK_BENCH_PASSWORD: &str = "arxiph-rss-bench-ephemeral-2026!";

const COSE_ALG_ML_DSA_65: i32 = -49;
const COSE_ALG_ES256: i32 = -7;

const TARGET_DOMAIN: &str = "example.com";
const TARGET_LOGIN_URI: &str = "https://login.example.com";
const SEED_PQ_RP_ID: &str = "pq-seed.example";
const SEED_CLASSICAL_RP_ID: &str = "classical-seed.example";
const AUTOFILL_PQ_RP_ID: &str = "pq-autofill.example";
const AUTOFILL_CLASSICAL_RP_ID: &str = "classical-autofill.example";
const SAVE_LOGIN_URI: &str = "https://signup.save-bench.example";

const KEY_LEN: usize = 32;
const WRAPPED_KEY_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Seed,
    Autofill,
    Save,
    SaveQueued,
}

impl Scenario {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::Autofill => "autofill",
            Self::Save => "save",
            Self::SaveQueued => "save-queued",
        }
    }
}

struct CliArgs {
    db: PathBuf,
    scenario: Scenario,
    hold_file: Option<PathBuf>,
    items: u32,
}

struct ScenarioOutcome {
    matched: usize,
    pq_alg: i32,
    classical_alg: i32,
}

fn usage() -> String {
    format!(
        "usage: arxiph-autofill-rss-bench --db <path> --scenario <seed|autofill|save|save-queued> [--hold-file <path>] [--items <N>] (budget: {AUTOFILL_MEMORY_BUDGET_BYTES} bytes)"
    )
}

fn parse_args() -> Result<CliArgs, String> {
    let mut it = std::env::args().skip(1);
    let mut db: Option<PathBuf> = None;
    let mut scenario: Option<Scenario> = None;
    let mut hold_file: Option<PathBuf> = None;
    let mut items: u32 = DEFAULT_ITEMS;

    while let Some(arg) = it.next() {
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (arg.as_str(), None),
        };
        let mut take_value = |name: &str| -> Result<String, String> {
            match inline_val.clone().or_else(|| it.next()) {
                Some(v) if !v.is_empty() => Ok(v),
                _ => Err(format!("missing value for {name}\n{}", usage())),
            }
        };

        match flag {
            "--db" => {
                db = Some(PathBuf::from(take_value("--db")?));
            }
            "--scenario" => {
                let raw = take_value("--scenario")?;
                scenario = match raw.as_str() {
                    "seed" => Some(Scenario::Seed),
                    "autofill" => Some(Scenario::Autofill),
                    "save" => Some(Scenario::Save),
                    "save-queued" => Some(Scenario::SaveQueued),
                    other => {
                        return Err(format!(
                            "invalid --scenario '{other}' (expected 'seed', 'autofill', 'save', or 'save-queued')\n{}",
                            usage()
                        ));
                    }
                };
            }
            "--hold-file" => {
                hold_file = Some(PathBuf::from(take_value("--hold-file")?));
            }
            "--items" => {
                let raw = take_value("--items")?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid integer for --items: '{raw}'"))?;
                if parsed == 0 {
                    return Err("--items must be >= 1".to_owned());
                }
                items = parsed;
            }
            "-h" | "--help" => {
                return Err(usage());
            }
            other => {
                return Err(format!("unknown argument '{other}'\n{}", usage()));
            }
        }
    }

    let db = db.ok_or_else(|| format!("missing required --db <path>\n{}", usage()))?;
    let scenario = scenario.ok_or_else(|| {
        format!(
            "missing required --scenario <seed|autofill|save|save-queued>\n{}",
            usage()
        )
    })?;

    Ok(CliArgs {
        db,
        scenario,
        hold_file,
        items,
    })
}

/// Pure-Rust lowercase hex encoder avoiding any extra crate dependency in `arxiph-ffi`.
fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// File-backed `encrypted_sqlite::Keystore` fallback used strictly when an ad-hoc signed
/// `xcrun simctl spawn` simulator process lacks Apple `keychain-access-groups` entitlements
/// (`OSStatus -34018`). Shares wrapped keys cleanly between the `seed` and `autofill` processes
/// inside the ephemeral simulator run directory without touching the host Keychain.
#[derive(Debug, Clone)]
struct HarnessFileKeystore {
    dir: PathBuf,
}

impl HarnessFileKeystore {
    fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn slot_path(&self, prefix: &str, slot: &str) -> Result<PathBuf, EncryptedSqliteError> {
        if slot.is_empty() {
            return Err(EncryptedSqliteError::Keystore(
                "keystore slot must not be empty".to_owned(),
            ));
        }
        // Hash long Private Base keystore slot names (which can exceed 140 chars) with BLAKE3 so
        // the resulting filename always fits well below APFS/POSIX NAME_MAX (255 bytes).
        let digest = arxiph_crypto::keyed_domain_digest(
            "Arxiph RSS bench keystore slot v1",
            slot.as_bytes(),
        );
        Ok(self
            .dir
            .join(format!("{prefix}-{}.bin", encode_hex_lower(&digest))))
    }

    fn read_key_file(path: &Path) -> Result<Option<LocalDbKey>, EncryptedSqliteError> {
        let mut bytes = match fs::read(path) {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(EncryptedSqliteError::Keystore(format!(
                    "read '{}': {err}",
                    path.display()
                )));
            }
        };
        let key = key_from_slice(&bytes);
        bytes.zeroize();
        key.map(Some)
    }

    fn write_key_file(&self, path: &Path, key: &LocalDbKey) -> Result<(), EncryptedSqliteError> {
        fs::create_dir_all(&self.dir).map_err(|err| {
            EncryptedSqliteError::Keystore(format!("create '{}': {err}", self.dir.display()))
        })?;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(path).map_err(|err| {
            EncryptedSqliteError::Keystore(format!("open '{}': {err}", path.display()))
        })?;
        file.write_all(key.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|err| {
                EncryptedSqliteError::Keystore(format!("write '{}': {err}", path.display()))
            })?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            EncryptedSqliteError::Keystore(format!("chmod '{}': {err}", path.display()))
        })?;
        Ok(())
    }

    fn get_or_create_at(&self, path: &Path) -> Result<LocalDbKey, EncryptedSqliteError> {
        if let Some(existing) = Self::read_key_file(path)? {
            return Ok(existing);
        }
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|err| EncryptedSqliteError::Keystore(format!("CSPRNG failed: {err}")))?;
        let fresh = LocalDbKey::from_bytes(bytes);
        bytes.zeroize();
        self.write_key_file(path, &fresh)?;
        Ok(fresh)
    }
}

fn key_from_slice(bytes: &[u8]) -> Result<LocalDbKey, EncryptedSqliteError> {
    if bytes.len() != KEY_LEN {
        return Err(EncryptedSqliteError::Keystore(format!(
            "invalid key length ({} bytes)",
            bytes.len()
        )));
    }
    let mut raw = [0u8; KEY_LEN];
    raw.copy_from_slice(bytes);
    let key = LocalDbKey::from_bytes(raw);
    raw.zeroize();
    Ok(key)
}

impl Keystore for HarnessFileKeystore {
    fn wrap_key(
        &self,
        slot: &str,
        key: &LocalDbKey,
    ) -> Result<WrappedLocalKey, EncryptedSqliteError> {
        let path = self.slot_path("key", slot)?;
        self.write_key_file(&path, key)?;
        Ok(WrappedLocalKey {
            version: WRAPPED_KEY_VERSION,
            backend: KeystoreBackendKind::InMemoryTest,
            key_slot: slot.to_owned(),
            wrapped_bytes: key.as_bytes().to_vec(),
        })
    }

    fn unwrap_key(&self, wrapped: &WrappedLocalKey) -> Result<LocalDbKey, EncryptedSqliteError> {
        let path = self.slot_path("key", &wrapped.key_slot)?;
        if wrapped.version != WRAPPED_KEY_VERSION
            || wrapped.backend != KeystoreBackendKind::InMemoryTest
        {
            return Err(EncryptedSqliteError::Keystore(
                "wrapped key version or backend mismatch".to_owned(),
            ));
        }
        if Self::read_key_file(&path)?.is_none() {
            return Err(EncryptedSqliteError::Keystore(format!(
                "missing slot '{}'",
                wrapped.key_slot
            )));
        }
        key_from_slice(&wrapped.wrapped_bytes)
    }

    fn get_or_create_key(&self, slot: &str) -> Result<LocalDbKey, EncryptedSqliteError> {
        self.get_or_create_at(&self.slot_path("key", slot)?)
    }

    fn delete_key(&self, slot: &str) -> Result<(), EncryptedSqliteError> {
        for prefix in ["key", "dev"] {
            let path = self.slot_path(prefix, slot)?;
            if let Err(err) = fs::remove_file(&path)
                && err.kind() != io::ErrorKind::NotFound
            {
                return Err(EncryptedSqliteError::Keystore(format!(
                    "remove '{}': {err}",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    fn backend_kind(&self) -> KeystoreBackendKind {
        KeystoreBackendKind::InMemoryTest
    }

    fn is_non_migrating(&self) -> bool {
        true
    }

    fn get_or_create_device_bound_secret(
        &self,
        slot: &str,
    ) -> Result<LocalDbKey, EncryptedSqliteError> {
        self.get_or_create_at(&self.slot_path("dev", slot)?)
    }

    fn get_device_bound_secret(
        &self,
        slot: &str,
    ) -> Result<Option<LocalDbKey>, EncryptedSqliteError> {
        Self::read_key_file(&self.slot_path("dev", slot)?)
    }
}

fn is_keystore_unavailable_error(err: &FfiError) -> bool {
    let text = err.to_string().to_ascii_lowercase();
    text.contains("keychain")
        || text.contains("keystore")
        || text.contains("osstatus")
        || text.contains("-34018")
        || text.contains("e2004")
        || text.contains("entitlement")
}

/// Open the mobile-profile [`FfiVaultHandle`] via [`FfiVaultHandle::open_mobile`], falling back to
/// an identical `VaultProfile::Mobile` handle backed by [`HarnessFileKeystore`] only when the
/// simulator process lacks Keychain entitlements (`OSStatus -34018`).
async fn open_mobile_handle(db_path: &Path) -> Result<Arc<FfiVaultHandle>, String> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create db directory '{}': {err}",
                parent.display()
            )
        })?;
    }

    let db_str = db_path.to_string_lossy().into_owned();
    let keystore_dir = db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".rss-bench-keystore");

    // If a previous `seed` run already used the harness file keystore in this ephemeral directory,
    // use the matching keystore directly so `autofill` unwraps the exact same DB key.
    let use_harness_keystore = keystore_dir.is_dir();

    if !use_harness_keystore {
        let existed_before = db_path.exists();
        let parent_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
        let pre_existing: std::collections::HashSet<PathBuf> = if existed_before {
            std::collections::HashSet::new()
        } else {
            fs::read_dir(parent_dir)
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect()
        };

        match FfiVaultHandle::open_mobile(db_str, "Personal".to_owned()).await {
            Ok(handle) => return Ok(handle),
            Err(err) if is_keystore_unavailable_error(&err) => {
                eprintln!(
                    "arxiph-autofill-rss-bench: OS Keychain unavailable in unsigned simulator ({err}); using ephemeral HarnessFileKeystore"
                );
                // Clean up any partial DB / sidecar files created by the failed `open_mobile`
                // attempt so Private Base does not mistake them for a restored vault (E7518).
                if !existed_before && let Ok(entries) = fs::read_dir(parent_dir) {
                    for entry in entries.filter_map(Result::ok) {
                        let path = entry.path();
                        if !pre_existing.contains(&path) {
                            if path.is_dir() {
                                let _ = fs::remove_dir_all(&path);
                            } else {
                                let _ = fs::remove_file(&path);
                            }
                        }
                    }
                }
            }
            Err(err) => {
                return Err(format!("FfiVaultHandle::open_mobile failed: {err}"));
            }
        }
    }

    let lock_config = arxiph_store::default_lock_config();

    let keystore: Arc<dyn Keystore> = Arc::new(HarnessFileKeystore::new(keystore_dir));
    let pb_opts = Options {
        database_name: "Personal".to_owned(),
        keystore: QuickstartKeystore::Custom(keystore),
        lan_discovery: false,
        network_enabled: false,
        relay_presence_discovery: false,
        #[cfg(feature = "sync")]
        wake: Wake::Off,
        relay_endpoint: None,
        virtual_device: None,
        ..Options::default()
    };

    let open_options = VaultOpenOptions {
        profile: VaultProfile::Mobile,
        vault_name: "Personal".to_owned(),
        lock_config,
        privatebase_options: pb_opts,
        ..VaultOpenOptions::default()
    };

    let vault = ArxiphVault::open(db_path, open_options)
        .await
        .map_err(|err| format!("ArxiphVault::open fallback failed: {err}"))?;
    Ok(FfiVaultHandle::from_vault(Arc::new(vault)))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_052_800)
}

fn deterministic_hash(seed_byte: u8, tag: u8) -> Vec<u8> {
    let mut hash = vec![seed_byte; 32];
    hash[0] = tag;
    hash[31] = seed_byte ^ tag;
    hash
}

fn build_seeded_login(
    index: u32,
    vault_id: arxiph_core::ids::VaultId,
    now_ms: u64,
) -> Result<VaultItem, String> {
    let item_ts = now_ms.saturating_add(u64::from(index));
    let mut rand_tail = [0u8; 10];
    rand_tail[0..4].copy_from_slice(&index.to_be_bytes());
    rand_tail[4..10].copy_from_slice(b"bp-rss");
    let item_id = ItemId::new_v7(item_ts, rand_tail);

    let (title, username, uri_str, include_totp) = if index < 3 {
        (
            format!("Example Cloud Account {}", index + 1),
            format!("alice+{}@{TARGET_DOMAIN}", index + 1),
            if index == 0 {
                format!("{TARGET_LOGIN_URI}/signin")
            } else {
                format!("https://portal-{index}.{TARGET_DOMAIN}/auth")
            },
            true,
        )
    } else {
        (
            format!("Service Entry #{index}"),
            format!("user-{index}@service-{index}.bench.example"),
            format!("https://app-{index}.bench.example/login"),
            index.is_multiple_of(4),
        )
    };

    let totp = if include_totp {
        let mut raw_secret = b"12345678901234567890".to_vec();
        raw_secret[0] = u8::try_from(index % 251).unwrap_or(1);
        let secret = TotpSecret::new(
            secret_bytes(raw_secret),
            TotpAlgorithm::Sha1,
            6,
            30,
            Some(title.clone()),
            Some(username.clone()),
        )
        .map_err(|err| format!("failed to build TOTP secret for item {index}: {err}"))?;
        Some(secret)
    } else {
        None
    };

    let mut item = VaultItem::new(
        ItemMetadata::new(item_id, vault_id, ItemType::Login, title, item_ts),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some(username),
            password: Some(SecretString::from(format!(
                "bench-entry-secret-{index:04}!"
            ))),
            uris: vec![LoginUri::new(uri_str, Some(MatchMode::Domain))],
            totp,
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }))),
    )
    .map_err(|err| format!("failed to construct seeded login item {index}: {err}"))?;
    item.sync_metadata_from_payload();
    Ok(item)
}

async fn run_seed(
    db_path: &Path,
    password: &Zeroizing<String>,
    items: u32,
) -> Result<ScenarioOutcome, String> {
    let handle = open_mobile_handle(db_path).await?;
    handle
        .configure_master_password_mobile(password.as_str().to_owned())
        .map_err(|err| format!("configure_master_password_mobile failed: {err}"))?;

    let now_secs = current_unix_secs();
    let now_ms = now_secs.saturating_mul(1_000);
    let now_ms_i64 = i64::try_from(now_ms).unwrap_or(1_767_052_800_000);

    {
        let vault = handle
            .vault_arc()
            .map_err(|err| format!("vault_arc failed during seed: {err}"))?;
        let vault_id = vault.vault_id();
        for index in 0..items {
            let item = build_seeded_login(index, vault_id, now_ms)?;
            vault
                .put_item(&item, now_ms.saturating_add(u64::from(index)))
                .await
                .map_err(|err| format!("put_item({index}) failed: {err}"))?;
        }
    }

    // Seed a post-quantum ML-DSA-65 (-49) passkey via pre-hashed 32-byte clientDataHash.
    let pq_create = handle
        .passkey_make_credential_with_client_data_hash(
            FfiPasskeyCreateWithHashRequest {
                origin: format!("https://login.{SEED_PQ_RP_ID}"),
                rp_id: SEED_PQ_RP_ID.to_owned(),
                rp_name: Some("Arxiph PQ Seed RP".to_owned()),
                user_id: b"seed-pq-user-01".to_vec(),
                user_name: format!("alice@{SEED_PQ_RP_ID}"),
                user_display_name: "Alice PQ".to_owned(),
                client_data_hash: deterministic_hash(0xA5, 0x01),
                pub_key_cred_params: vec![COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
                user_verification_required: true,
                user_verified: true,
            },
            now_ms_i64,
        )
        .await
        .map_err(|err| {
            format!("seed PQ passkey_make_credential_with_client_data_hash failed: {err}")
        })?;
    if pq_create.algorithm != COSE_ALG_ML_DSA_65 {
        return Err(format!(
            "expected PQ ML-DSA-65 (-49) during seed, got {}",
            pq_create.algorithm
        ));
    }
    let pq_alg = pq_create.algorithm;
    drop(pq_create);

    // Seed a classical ES256 (-7) passkey for legacy Relying Party fallback coverage.
    let classical_create = handle
        .passkey_make_credential_with_client_data_hash(
            FfiPasskeyCreateWithHashRequest {
                origin: format!("https://login.{SEED_CLASSICAL_RP_ID}"),
                rp_id: SEED_CLASSICAL_RP_ID.to_owned(),
                rp_name: Some("Arxiph Classical Seed RP".to_owned()),
                user_id: b"seed-es256-user-01".to_vec(),
                user_name: format!("bob@{SEED_CLASSICAL_RP_ID}"),
                user_display_name: "Bob Classical".to_owned(),
                client_data_hash: deterministic_hash(0x5A, 0x02),
                pub_key_cred_params: vec![COSE_ALG_ES256],
                user_verification_required: true,
                user_verified: true,
            },
            now_ms_i64.saturating_add(1),
        )
        .await
        .map_err(|err| {
            format!("seed ES256 passkey_make_credential_with_client_data_hash failed: {err}")
        })?;
    if classical_create.algorithm != COSE_ALG_ES256 {
        return Err(format!(
            "expected classical ES256 (-7) during seed, got {}",
            classical_create.algorithm
        ));
    }
    let classical_alg = classical_create.algorithm;
    drop(classical_create);

    // Publish `<db_path>.arxiph-save-pk` so the `save-queued` scenario can seal pending saves
    // without opening SQLite or running Argon2id.
    handle
        .drain_pending_saves()
        .await
        .map_err(|err| format!("drain_pending_saves during seed failed: {err}"))?;

    handle
        .lock()
        .map_err(|err| format!("lock after seed failed: {err}"))?;
    if !handle.is_locked() {
        handle.close().await;
        return Err("vault did not report locked after seed lock()".to_owned());
    }
    handle.close().await;

    Ok(ScenarioOutcome {
        matched: usize::try_from(items).unwrap_or(0),
        pq_alg,
        classical_alg,
    })
}

async fn run_autofill(
    db_path: &Path,
    password: &Zeroizing<String>,
) -> Result<ScenarioOutcome, String> {
    let handle = open_mobile_handle(db_path).await?;
    if !handle.is_locked() {
        handle.close().await;
        return Err(
            "seeded vault was unexpectedly unlocked before unlock_with_password".to_owned(),
        );
    }

    // 1. Unlock with 19 MiB Argon2id mobile profile.
    handle
        .unlock_with_password(password.as_str().to_owned())
        .map_err(|err| format!("unlock_with_password failed: {err}"))?;

    // 2. URI / eTLD+1 candidate lookup.
    let matches = handle
        .lookup_for_uri(TARGET_LOGIN_URI.to_owned())
        .await
        .map_err(|err| format!("lookup_for_uri failed: {err}"))?;
    if matches.is_empty() {
        handle.close().await;
        return Err(format!(
            "lookup_for_uri({TARGET_LOGIN_URI}) returned 0 matches"
        ));
    }

    let now_secs = current_unix_secs();
    let now_ms_i64 = i64::try_from(now_secs.saturating_mul(1_000)).unwrap_or(1_767_052_800_000);

    // 3. Reveal password & generate live TOTP without ever logging plaintext secrets.
    let matched_count = matches.len();
    let chosen_id = matches
        .iter()
        .find(|m| m.has_totp)
        .unwrap_or(&matches[0])
        .item_id
        .clone();
    drop(matches);

    let revealed = handle
        .reveal_credential(chosen_id.clone(), now_secs)
        .await
        .map_err(|err| format!("reveal_credential failed: {err}"))?;
    let pw_len = revealed.password.as_ref().map_or(0, String::len);
    if pw_len == 0 {
        handle.close().await;
        return Err("reveal_credential returned empty password".to_owned());
    }
    black_box(pw_len);
    drop(revealed);

    let totp = handle
        .generate_totp(chosen_id, now_secs)
        .await
        .map_err(|err| format!("generate_totp failed: {err}"))?;
    if totp.code.is_empty() {
        handle.close().await;
        return Err("generate_totp returned empty code".to_owned());
    }
    black_box(totp.code.len());
    drop(totp);

    // 4. Post-quantum ML-DSA-65 (-49) passkey registration + assertion over pre-hashed clientDataHash.
    let pq_created = handle
        .passkey_make_credential_with_client_data_hash(
            FfiPasskeyCreateWithHashRequest {
                origin: format!("https://auth.{AUTOFILL_PQ_RP_ID}"),
                rp_id: AUTOFILL_PQ_RP_ID.to_owned(),
                rp_name: Some("Arxiph PQ AutoFill RP".to_owned()),
                user_id: b"autofill-pq-user".to_vec(),
                user_name: format!("alice@{AUTOFILL_PQ_RP_ID}"),
                user_display_name: "Alice PQ".to_owned(),
                client_data_hash: deterministic_hash(0xB1, 0x11),
                pub_key_cred_params: vec![COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
                user_verification_required: true,
                user_verified: true,
            },
            now_ms_i64,
        )
        .await
        .map_err(|err| {
            format!("autofill PQ passkey_make_credential_with_client_data_hash failed: {err}")
        })?;
    if pq_created.algorithm != COSE_ALG_ML_DSA_65 {
        handle.close().await;
        return Err(format!(
            "expected PQ ML-DSA-65 (-49) during autofill, got {}",
            pq_created.algorithm
        ));
    }
    let pq_alg = pq_created.algorithm;
    let pq_cred_id = pq_created.credential_id;
    drop(pq_created.attestation_object);
    drop(pq_created.client_data_json);

    let pq_assertion = handle
        .passkey_get_assertion_with_client_data_hash(FfiPasskeyAssertionWithHashRequest {
            origin: format!("https://auth.{AUTOFILL_PQ_RP_ID}"),
            rp_id: AUTOFILL_PQ_RP_ID.to_owned(),
            client_data_hash: deterministic_hash(0xB2, 0x12),
            allow_credential_ids: vec![pq_cred_id],
            user_verification_required: true,
            user_verified: true,
        })
        .await
        .map_err(|err| {
            format!("autofill PQ passkey_get_assertion_with_client_data_hash failed: {err}")
        })?;
    if pq_assertion.signature.is_empty() || !pq_assertion.client_data_json.is_empty() {
        handle.close().await;
        return Err("autofill PQ passkey assertion returned invalid output".to_owned());
    }
    black_box(pq_assertion.signature.len());
    drop(pq_assertion);

    // Also exercise discoverable assertion against the seeded PQ passkey.
    let seeded_pq_assertion = handle
        .passkey_get_assertion_with_client_data_hash(FfiPasskeyAssertionWithHashRequest {
            origin: format!("https://login.{SEED_PQ_RP_ID}"),
            rp_id: SEED_PQ_RP_ID.to_owned(),
            client_data_hash: deterministic_hash(0xB3, 0x13),
            allow_credential_ids: Vec::new(),
            user_verification_required: true,
            user_verified: true,
        })
        .await
        .map_err(|err| {
            format!("seeded PQ passkey_get_assertion_with_client_data_hash failed: {err}")
        })?;
    if seeded_pq_assertion.signature.is_empty() {
        handle.close().await;
        return Err("seeded PQ passkey assertion returned empty signature".to_owned());
    }
    black_box(seeded_pq_assertion.signature.len());
    drop(seeded_pq_assertion);

    // 5. Classical ES256 (-7) passkey registration + assertion over pre-hashed clientDataHash.
    let classical_created = handle
        .passkey_make_credential_with_client_data_hash(
            FfiPasskeyCreateWithHashRequest {
                origin: format!("https://auth.{AUTOFILL_CLASSICAL_RP_ID}"),
                rp_id: AUTOFILL_CLASSICAL_RP_ID.to_owned(),
                rp_name: Some("Arxiph Classical AutoFill RP".to_owned()),
                user_id: b"autofill-es256-user".to_vec(),
                user_name: format!("bob@{AUTOFILL_CLASSICAL_RP_ID}"),
                user_display_name: "Bob Classical".to_owned(),
                client_data_hash: deterministic_hash(0xC1, 0x21),
                pub_key_cred_params: vec![COSE_ALG_ES256],
                user_verification_required: true,
                user_verified: true,
            },
            now_ms_i64.saturating_add(1),
        )
        .await
        .map_err(|err| {
            format!("autofill ES256 passkey_make_credential_with_client_data_hash failed: {err}")
        })?;
    if classical_created.algorithm != COSE_ALG_ES256 {
        handle.close().await;
        return Err(format!(
            "expected classical ES256 (-7) during autofill, got {}",
            classical_created.algorithm
        ));
    }
    let classical_alg = classical_created.algorithm;
    let classical_cred_id = classical_created.credential_id;
    drop(classical_created.attestation_object);
    drop(classical_created.client_data_json);

    let classical_assertion = handle
        .passkey_get_assertion_with_client_data_hash(FfiPasskeyAssertionWithHashRequest {
            origin: format!("https://auth.{AUTOFILL_CLASSICAL_RP_ID}"),
            rp_id: AUTOFILL_CLASSICAL_RP_ID.to_owned(),
            client_data_hash: deterministic_hash(0xC2, 0x22),
            allow_credential_ids: vec![classical_cred_id],
            user_verification_required: true,
            user_verified: true,
        })
        .await
        .map_err(|err| {
            format!("autofill ES256 passkey_get_assertion_with_client_data_hash failed: {err}")
        })?;
    if classical_assertion.signature.is_empty() || !classical_assertion.client_data_json.is_empty()
    {
        handle.close().await;
        return Err("autofill ES256 passkey assertion returned invalid output".to_owned());
    }
    black_box(classical_assertion.signature.len());
    drop(classical_assertion);

    // 6. Lock and close cleanly, evicting vault keys and search index.
    handle
        .lock()
        .map_err(|err| format!("lock after autofill failed: {err}"))?;
    if !handle.is_locked() {
        handle.close().await;
        return Err("vault did not report locked after autofill lock()".to_owned());
    }
    handle.close().await;

    Ok(ScenarioOutcome {
        matched: matched_count,
        pq_alg,
        classical_alg,
    })
}

/// AutoFill save-password path: the same unlock as `autofill`, then `save_login` creating a new
/// login and updating its password. `matched` reports the number of successful saves.
async fn run_save(db_path: &Path, password: &Zeroizing<String>) -> Result<ScenarioOutcome, String> {
    let handle = open_mobile_handle(db_path).await?;
    if !handle.is_locked() {
        handle.close().await;
        return Err(
            "seeded vault was unexpectedly unlocked before unlock_with_password".to_owned(),
        );
    }
    handle
        .unlock_with_password(password.as_str().to_owned())
        .map_err(|err| format!("unlock_with_password failed: {err}"))?;

    let now_ms = current_unix_secs().saturating_mul(1_000);
    let created = handle
        .save_login(
            SAVE_LOGIN_URI.to_owned(),
            "carol@save-bench.example".to_owned(),
            "save-bench-Secret-1".to_owned(),
            None,
            now_ms,
        )
        .await
        .map_err(|err| format!("save_login (create) failed: {err}"))?;
    if created.action != FfiSaveLoginAction::Created {
        handle.close().await;
        return Err(format!("expected Created, got {:?}", created.action));
    }
    let updated = handle
        .save_login(
            SAVE_LOGIN_URI.to_owned(),
            "carol@save-bench.example".to_owned(),
            "save-bench-Secret-2".to_owned(),
            None,
            now_ms.saturating_add(1),
        )
        .await
        .map_err(|err| format!("save_login (update) failed: {err}"))?;
    if updated.action != FfiSaveLoginAction::Updated || updated.item_id != created.item_id {
        handle.close().await;
        return Err(format!(
            "expected Updated of the same item, got {:?}",
            updated.action
        ));
    }

    handle
        .lock()
        .map_err(|err| format!("lock after save failed: {err}"))?;
    handle.close().await;

    Ok(ScenarioOutcome {
        matched: 2,
        pq_alg: 0,
        classical_alg: 0,
    })
}

/// Light AutoFill save-password path: seals two logins directly to `<db_path>.arxiph-pending-saves/`
/// using `<db_path>.arxiph-save-pk` without opening SQLite, touching Keychain, or running Argon2id.
async fn run_save_queued(db_path: &Path) -> Result<ScenarioOutcome, String> {
    let db_path_str = db_path.to_string_lossy().into_owned();
    if !has_pending_save_sealing_key(db_path_str.clone()) {
        return Err(format!(
            "missing pending-save sealing key for '{}' (run --scenario seed first)",
            db_path.display()
        ));
    }

    let now_ms = current_unix_secs().saturating_mul(1_000);
    let first = queue_sealed_login_save(
        db_path_str.clone(),
        SAVE_LOGIN_URI.to_owned(),
        "dave@save-bench.example".to_owned(),
        "queued-save-Secret-1".to_owned(),
        Some("Queued Bench Login".to_owned()),
        now_ms,
    )
    .await
    .map_err(|err| format!("queue_sealed_login_save (1) failed: {err}"))?;
    if first.action != FfiSaveLoginAction::Queued {
        return Err(format!("expected Queued, got {:?}", first.action));
    }

    let second = queue_sealed_login_save(
        db_path_str,
        SAVE_LOGIN_URI.to_owned(),
        "dave@save-bench.example".to_owned(),
        "queued-save-Secret-2".to_owned(),
        Some("Queued Bench Login".to_owned()),
        now_ms.saturating_add(1),
    )
    .await
    .map_err(|err| format!("queue_sealed_login_save (2) failed: {err}"))?;
    if second.action != FfiSaveLoginAction::Queued {
        return Err(format!("expected Queued, got {:?}", second.action));
    }

    Ok(ScenarioOutcome {
        matched: 2,
        pq_alg: 0,
        classical_alg: 0,
    })
}

fn load_bench_password() -> Zeroizing<String> {
    match std::env::var(ENV_BENCH_PASSWORD) {
        Ok(val) if !val.is_empty() => Zeroizing::new(val),
        _ => Zeroizing::new(FALLBACK_BENCH_PASSWORD.to_owned()),
    }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("arxiph-autofill-rss-bench: {msg}");
            return ExitCode::from(2);
        }
    };

    let password = load_bench_password();

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("arxiph-autofill-rss-bench: failed to build tokio runtime: {err}");
            return ExitCode::from(5);
        }
    };

    let result = match args.scenario {
        Scenario::Seed => runtime.block_on(run_seed(&args.db, &password, args.items)),
        Scenario::Autofill => runtime.block_on(run_autofill(&args.db, &password)),
        Scenario::Save => runtime.block_on(run_save(&args.db, &password)),
        Scenario::SaveQueued => runtime.block_on(run_save_queued(&args.db)),
    };

    drop(password);
    drop(runtime);

    let outcome = match result {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("arxiph-autofill-rss-bench: {err}");
            return ExitCode::from(1);
        }
    };

    // Emit exactly one sentinel line (zero secrets) and flush so the host sampler reads it
    // immediately before inspecting Mach `proc_pid_rusage(RUSAGE_INFO_V4)`.
    println!(
        "ARXIPH_RSS_READY pid={} scenario={} matched={} pq_alg={} classical_alg={}",
        std::process::id(),
        args.scenario.as_str(),
        outcome.matched,
        outcome.pq_alg,
        outcome.classical_alg
    );
    let _ = io::stdout().flush();

    // Wait until `--hold-file` is removed by the host driver, bounded by a 15 s safety timeout.
    if let Some(hold_file) = &args.hold_file {
        let deadline = Instant::now() + HOLD_SAFETY_TIMEOUT;
        while hold_file.exists() {
            if Instant::now() >= deadline {
                eprintln!(
                    "arxiph-autofill-rss-bench: 15s safety timeout reached waiting for hold-file removal"
                );
                break;
            }
            std::thread::sleep(HOLD_POLL_INTERVAL);
        }
    }

    ExitCode::SUCCESS
}
