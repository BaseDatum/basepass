// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arxiph-release`: signs a release for the Arxiph updater.
//!
//! - `sign-release`: hashes every asset in `--dist`, writes `SHA256SUMS` (+ `.minisig` and
//!   `.mldsa65.sig`) and the signed `latest.json` whose per-platform payloads each carry a
//!   minisign and an ML-DSA-65 signature, then re-verifies everything with the public keys
//!   compiled into the app (so a secret that doesn't match the shipped keys fails the release).
//! - `verify-release`: that verification on its own (anyone can run it on a downloaded release).
//! - `mldsa-public-key`: derive the base64 ML-DSA-65 verifying key from a seed file.
//!
//! Secrets come from the environment, never arguments: `ARXIPH_UPDATE_MINISIGN_KEY` (an
//! unencrypted minisign secret key file) and `ARXIPH_UPDATE_MLDSA_KEY` (base64 32-byte
//! ML-DSA-65 seed).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arxiph_update::download::{hex, verify_payload_file};
use arxiph_update::manifest::{self, HybridSignature, Manifest, PlatformAsset, SignedManifest};
use arxiph_update::verify::{MANIFEST_CONTEXT, PAYLOAD_CONTEXT, SUMS_CONTEXT, TrustedKeys};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use ml_dsa::{Keypair as _, MlDsa65, Seed, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// Release asset name → `latest.json` platform key. The first five are required.
const PLATFORMS: &[(&str, &str, bool)] = &[
    ("Arxiph-macos-arm64.app.tar.gz", "darwin-aarch64", true),
    ("Arxiph-linux-x86_64.tar.gz", "linux-x86_64", true),
    ("Arxiph-linux-aarch64.tar.gz", "linux-aarch64", true),
    ("Arxiph-windows-x86_64.zip", "windows-x86_64", true),
    ("Arxiph-windows-aarch64.zip", "windows-aarch64", true),
    (
        "Arxiph-linux-x86_64.AppImage",
        "linux-x86_64-appimage",
        false,
    ),
    (
        "Arxiph-linux-aarch64.AppImage",
        "linux-aarch64-appimage",
        false,
    ),
];

const LATEST_JSON: &str = "latest.json";
const SUMS: &str = "SHA256SUMS";
const SUMS_MINISIG: &str = "SHA256SUMS.minisig";
const SUMS_MLDSA: &str = "SHA256SUMS.mldsa65.sig";

#[derive(Parser)]
#[command(
    name = "arxiph-release",
    about = "Sign and verify Arxiph release assets"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write SHA256SUMS, its signatures and the signed latest.json into DIST.
    SignRelease {
        #[arg(long)]
        dist: PathBuf,
        /// Release version without the leading `v` (e.g. 0.1.1 or 0.1.1-rc.1).
        #[arg(long)]
        version: String,
        /// Git tag (e.g. v0.1.1).
        #[arg(long)]
        tag: String,
        /// GitHub `owner/repo` the release lives in.
        #[arg(long, default_value = "BaseDatum/arxiph")]
        repo: String,
        /// Base URL payloads are downloaded from (tests); defaults to the GitHub release.
        #[arg(long)]
        base_url: Option<String>,
        /// Allow missing required platforms (local testing only).
        #[arg(long)]
        allow_partial: bool,
    },
    /// Verify latest.json, SHA256SUMS and every payload in DIST with the compiled-in keys.
    VerifyRelease {
        #[arg(long)]
        dist: PathBuf,
    },
    /// Print the base64 ML-DSA-65 verifying key for the base64 seed in SEED_FILE.
    MldsaPublicKey {
        #[arg(long)]
        seed_file: PathBuf,
    },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Cmd::SignRelease {
            dist,
            version,
            tag,
            repo,
            base_url,
            allow_partial,
        } => sign_release(
            &dist,
            &version,
            &tag,
            &repo,
            base_url.as_deref(),
            allow_partial,
        )
        .and_then(|()| verify_release(&dist)),
        Cmd::VerifyRelease { dist } => verify_release(&dist),
        Cmd::MldsaPublicKey { seed_file } => fs::read_to_string(&seed_file)
            .map_err(|e| format!("{}: {e}", seed_file.display()))
            .and_then(|seed| MlDsaSigner::from_b64(&seed))
            .map(|signer| println!("{}", signer.public_key_b64())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("arxiph-release: {err}");
            ExitCode::FAILURE
        }
    }
}

type Result<T, E = String> = std::result::Result<T, E>;

struct MlDsaSigner(SigningKey<MlDsa65>);

impl MlDsaSigner {
    fn from_b64(seed_b64: &str) -> Result<Self> {
        let raw = Zeroizing::new(
            B64.decode(seed_b64.trim())
                .map_err(|_| "ML-DSA seed is not base64".to_owned())?,
        );
        let seed = Seed::try_from(raw.as_slice())
            .map_err(|_| format!("ML-DSA seed is {} bytes, expected 32", raw.len()))?;
        Ok(Self(SigningKey::<MlDsa65>::from_seed(&seed)))
    }

    fn public_key_b64(&self) -> String {
        B64.encode(self.0.verifying_key().encode().as_slice())
    }

    fn sign(&self, context: &[u8], message: &[u8]) -> Result<String> {
        let sig = self
            .0
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| "ML-DSA signing failed".to_owned())?;
        Ok(B64.encode(sig.encode().as_slice()))
    }
}

struct Signers {
    minisign_sk: minisign::SecretKey,
    minisign_pk: minisign::PublicKey,
    mldsa: MlDsaSigner,
}

impl Signers {
    fn from_env() -> Result<Self> {
        let minisign_text = Zeroizing::new(
            std::env::var("ARXIPH_UPDATE_MINISIGN_KEY")
                .map_err(|_| "ARXIPH_UPDATE_MINISIGN_KEY is not set".to_owned())?,
        );
        let mldsa_seed = Zeroizing::new(
            std::env::var("ARXIPH_UPDATE_MLDSA_KEY")
                .map_err(|_| "ARXIPH_UPDATE_MLDSA_KEY is not set".to_owned())?,
        );
        let minisign_sk = minisign::SecretKeyBox::from_string(minisign_text.trim())
            .and_then(minisign::SecretKeyBox::into_unencrypted_secret_key)
            .map_err(|e| format!("ARXIPH_UPDATE_MINISIGN_KEY: {e}"))?;
        let minisign_pk = minisign::PublicKey::from_secret_key(&minisign_sk)
            .map_err(|e| format!("ARXIPH_UPDATE_MINISIGN_KEY: {e}"))?;
        Ok(Self {
            minisign_sk,
            minisign_pk,
            mldsa: MlDsaSigner::from_b64(&mldsa_seed)?,
        })
    }

    fn minisign(&self, data: impl std::io::Read, trusted_comment: &str) -> Result<String> {
        minisign::sign(
            Some(&self.minisign_pk),
            &self.minisign_sk,
            data,
            Some(trusted_comment),
            None,
        )
        .map(minisign::SignatureBox::into_string)
        .map_err(|e| format!("minisign: {e}"))
    }
}

fn sign_release(
    dist: &Path,
    version: &str,
    tag: &str,
    repo: &str,
    base_url: Option<&str>,
    allow_partial: bool,
) -> Result<()> {
    semver::Version::parse(version).map_err(|e| format!("--version {version}: {e}"))?;
    if tag.trim_start_matches('v') != version {
        return Err(format!("tag {tag} does not match version {version}"));
    }
    let signers = Signers::from_env()?;
    for stale in [LATEST_JSON, SUMS, SUMS_MINISIG, SUMS_MLDSA] {
        let _ = fs::remove_file(dist.join(stale));
    }
    let base = base_url.map_or_else(
        || format!("https://github.com/{repo}/releases/download/{tag}"),
        |b| b.trim_end_matches('/').to_owned(),
    );

    let mut assets: Vec<String> = fs::read_dir(dist)
        .map_err(|e| format!("{}: {e}", dist.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    assets.sort();
    if assets.is_empty() {
        return Err(format!("{} has no assets", dist.display()));
    }

    let mut sums = String::new();
    let mut platforms = BTreeMap::new();
    for name in &assets {
        let path = dist.join(name);
        let (size, sha256, sha512) = digest_file(&path)?;
        sums.push_str(&format!("{sha256}  {name}\n"));
        let Some(&(_, key, _)) = PLATFORMS.iter().find(|(asset, _, _)| asset == name) else {
            continue;
        };
        let minisig = signers.minisign(
            File::open(&path).map_err(|e| format!("{name}: {e}"))?,
            &format!("arxiph {tag} {name}"),
        )?;
        let ml = signers.mldsa.sign(PAYLOAD_CONTEXT, &sha512)?;
        platforms.insert(
            key.to_owned(),
            PlatformAsset {
                name: name.clone(),
                url: format!("{base}/{name}"),
                size,
                sha256,
                sha512: hex(&sha512),
                signature: HybridSignature {
                    minisign: minisig,
                    ml_dsa_65: ml,
                },
            },
        );
        println!("signed {name} as {key}");
    }
    let missing: Vec<&str> = PLATFORMS
        .iter()
        .filter(|(_, key, required)| *required && !platforms.contains_key(*key))
        .map(|(asset, _, _)| *asset)
        .collect();
    if !missing.is_empty() && !allow_partial {
        return Err(format!("missing required assets: {}", missing.join(", ")));
    }

    fs::write(dist.join(SUMS), &sums).map_err(|e| format!("{SUMS}: {e}"))?;
    fs::write(
        dist.join(SUMS_MINISIG),
        signers.minisign(sums.as_bytes(), &format!("arxiph {tag} {SUMS}"))?,
    )
    .map_err(|e| format!("{SUMS_MINISIG}: {e}"))?;
    fs::write(
        dist.join(SUMS_MLDSA),
        signers.mldsa.sign(SUMS_CONTEXT, sums.as_bytes())? + "\n",
    )
    .map_err(|e| format!("{SUMS_MLDSA}: {e}"))?;

    let manifest = Manifest {
        product: manifest::PRODUCT.to_owned(),
        version: version.to_owned(),
        tag: tag.to_owned(),
        pub_date: utc_now(),
        notes_url: format!("https://github.com/{repo}/releases/tag/{tag}"),
        platforms,
    };
    let manifest_json =
        serde_json::to_string(&manifest).map_err(|e| format!("manifest JSON: {e}"))?;
    let signed = SignedManifest {
        schema: manifest::SCHEMA,
        signatures: HybridSignature {
            minisign: signers.minisign(
                manifest_json.as_bytes(),
                &format!("arxiph {tag} {LATEST_JSON}"),
            )?,
            ml_dsa_65: signers
                .mldsa
                .sign(MANIFEST_CONTEXT, manifest_json.as_bytes())?,
        },
        manifest: manifest_json,
    };
    let body = serde_json::to_string_pretty(&signed).map_err(|e| format!("latest.json: {e}"))?;
    fs::write(dist.join(LATEST_JSON), body + "\n").map_err(|e| format!("{LATEST_JSON}: {e}"))?;
    println!("wrote {LATEST_JSON}, {SUMS}, {SUMS_MINISIG}, {SUMS_MLDSA}");
    Ok(())
}

fn verify_release(dist: &Path) -> Result<()> {
    let keys = TrustedKeys::release().map_err(|e| e.to_string())?;
    let read = |name: &str| fs::read(dist.join(name)).map_err(|e| format!("{name}: {e}"));

    let manifest = manifest::parse_verified(&read(LATEST_JSON)?, &keys, None)
        .map_err(|e| format!("{LATEST_JSON}: {e}"))?;
    for (key, asset) in &manifest.platforms {
        verify_payload_file(&dist.join(&asset.name), asset, &keys)
            .map_err(|e| format!("{} ({key}): {e}", asset.name))?;
        println!("ok  {key:<24} {}", asset.name);
    }

    let sums = read(SUMS)?;
    let minisig = String::from_utf8(read(SUMS_MINISIG)?).map_err(|e| e.to_string())?;
    let mldsa = String::from_utf8(read(SUMS_MLDSA)?).map_err(|e| e.to_string())?;
    keys.verify_bytes(SUMS_CONTEXT, &sums, &minisig, &mldsa)
        .map_err(|e| format!("{SUMS}: {e}"))?;
    let sums = String::from_utf8(sums).map_err(|e| e.to_string())?;
    for line in sums.lines() {
        let (want, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("{SUMS}: malformed line {line:?}"))?;
        let (_, got, _) = digest_file(&dist.join(name))?;
        if got != want {
            return Err(format!("{name}: SHA-256 does not match {SUMS}"));
        }
    }
    println!(
        "verified {} {} ({} platforms) and {SUMS} with minisign + ML-DSA-65",
        LATEST_JSON,
        manifest.version,
        manifest.platforms.len()
    );
    Ok(())
}

/// `(size, sha256 hex, sha512 raw)`.
fn digest_file(path: &Path) -> Result<(u64, String, Vec<u8>)> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (mut s256, mut s512) = (Sha256::new(), Sha512::new());
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        size += n as u64;
        s256.update(&buf[..n]);
        s512.update(&buf[..n]);
    }
    Ok((size, hex(&s256.finalize()), s512.finalize().to_vec()))
}

/// RFC 3339 UTC timestamp without a date-time dependency.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}
