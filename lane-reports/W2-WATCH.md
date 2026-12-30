<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-WATCH

**Board task(s):** BP-19 (Watchtower + padded HIBP)
**Contract:** `docs/contracts/wave-2.md` (Seam W2-S4)

## 1. Files Written
- `crates/basepass-watchtower/Cargo.toml` — New Rune-free crate manifest (`default = ["hibp"]`; `--no-default-features` is zero-network and `wasm32-unknown-unknown`-clean).
- `crates/basepass-watchtower/src/lib.rs` — `#![forbid(unsafe_code)]` crate root declaring `directory`, `error`, `offline`, and `#[cfg(feature = "hibp")] pub mod hibp`, with root re-exports matching frozen Seam W2-S4.
- `crates/basepass-watchtower/src/error.rs` — Secret-free `WatchtowerError` enum (`Http`, `InvalidResponse`, `Directory`).
- `crates/basepass-watchtower/src/directory/two_factor_directory.json` — Bundled compile-time static JSON directory of 136 major 2FA-capable domains (with supported methods, official docs URLs, and additional domain aliases).
- `crates/basepass-watchtower/src/directory/mod.rs` — `TwoFactorEntry`, `TwoFactorDirectory` (`bundled`, `empty`, `from_json_str`, `lookup`, `len`, `is_empty`) using `include_str!` and `basepass_core::uri::registrable_domain` (zero OS/filesystem I/O) plus unit tests.
- `crates/basepass-watchtower/src/offline/mod.rs` — Offline `WatchtowerEngine`, `WatchtowerConfig`, `WatchtowerReport` (with `merge_findings`), `WatchtowerSummary`, `WatchtowerFinding`, `WatchtowerIssueKind`, `IssueSeverity`, implementing all 6 offline hygiene checks (weak passwords via `basepass_core::strength` / `zxcvbn`, reused passwords via ephemeral per-audit keyed BLAKE3 digest, aged credentials, insecure non-loopback `http://` login URIs, expiring/expired payment cards via Howard Hinnant `days_from_civil`, and missing 2FA via bundled directory) plus unit tests.
- `crates/basepass-watchtower/src/hibp/mod.rs` — `#[cfg(feature = "hibp")]` opt-in HIBP v3 Range API client (`HIBP_DEFAULT_BASE_URL`, `HIBP_ADD_PADDING_HEADER`, `HIBP_USER_AGENT`, `HibpConfig`, `HibpCheckResult`, `HibpClient`, `pq_tls_key_exchange_preferred`); **only** file in the workspace importing `sha1`; enforces 5-char uppercase SHA-1 k-anonymity prefixes, `Add-Padding: true`, `:0` dummy filtering, constant-time suffix matching, local prefix deduplication, disabled redirects, loopback-only `http://`, and post-quantum `rustls` TLS (`X25519MLKEM768`).
- `crates/basepass-watchtower/tests/offline_audit.rs` — Integration tests exercising all 6 offline hygiene checks with zero network calls, passkey 2FA coverage, secret non-leakage, custom thresholds, `merge_findings`, and ephemeral per-audit reuse salting.
- `crates/basepass-watchtower/tests/hibp_mock.rs` — Hermetic local TCP mock-server integration tests (zero external internet access, zero `sha1` import) verifying 5-char SHA-1 prefix-only wire payloads, `Add-Padding: true` and `User-Agent` headers, `:0` dummy filtering, local prefix deduplication, HTTP/parse error handling, PQ TLS preference, and `sha1` module confinement.

## 2. Public API Exposed
All frozen Seam W2-S4 symbols are defined and re-exported at crate root `basepass_watchtower`:
- `basepass_watchtower::error::WatchtowerError` (`Http(String)`, `InvalidResponse(String)`, `Directory(String)`)
- `basepass_watchtower::directory::{BUNDLED_TWO_FACTOR_DIRECTORY_JSON, TwoFactorEntry, TwoFactorDirectory}`
- `basepass_watchtower::offline`:
  - `pub enum IssueSeverity { Critical, Warning, Info }`
  - `pub enum WatchtowerIssueKind { WeakPassword { score: u8, warning: Option<String> }, ReusedPassword { reuse_group_id: String, count: usize }, AgedPassword { age_days: u64 }, InsecureHttpUri { uri: String }, ExpiringCard { exp_month: u8, exp_year: u16, expired: bool }, MissingTwoFactor { domain: String, docs_url: Option<String> }, BreachedPassword { prevalence: u64 } }`
  - `pub struct WatchtowerFinding { pub item_id: ItemId, pub item_title: String, pub severity: IssueSeverity, pub issue: WatchtowerIssueKind }`
  - `pub struct WatchtowerSummary { pub total_items_scanned: usize, pub weak_count: usize, pub reused_count: usize, pub aged_count: usize, pub insecure_uri_count: usize, pub expiring_card_count: usize, pub missing_2fa_count: usize, pub breached_count: usize, pub health_score: u8 }`
  - `pub struct WatchtowerReport { pub generated_at_ms: u64, pub summary: WatchtowerSummary, pub findings: Vec<WatchtowerFinding> }` (`merge_findings`)
  - `pub struct WatchtowerConfig { pub aged_threshold_days: u64, pub card_expiring_horizon_days: u64, pub weak_score_max: u8 }` (`Default`: 365, 60, 1)
  - `pub struct WatchtowerEngine` (`new()`, `with_directory(TwoFactorDirectory)`, `directory()`, `audit_offline(&self, items: &[VaultItem], now_ms: u64, config: &WatchtowerConfig) -> WatchtowerReport`)
- `basepass_watchtower::hibp` (`#[cfg(feature = "hibp")]`):
  - `pub const HIBP_DEFAULT_BASE_URL: &str = "https://api.pwnedpasswords.com";`
  - `pub const HIBP_ADD_PADDING_HEADER: &str = "Add-Padding";`
  - `pub const HIBP_USER_AGENT: &str = "BasePass-Watchtower/0.1";`
  - `pub struct HibpConfig { pub base_url: String, pub user_agent: String, pub timeout_secs: u64 }` (`Default`)
  - `pub struct HibpCheckResult { pub breached: bool, pub prevalence: u64 }`
  - `pub struct HibpClient` (`new(HibpConfig) -> Result<Self, WatchtowerError>`, `async fn check_password(&self, password: &SecretString) -> Result<HibpCheckResult, WatchtowerError>`, `async fn audit_items(&self, items: &[VaultItem]) -> Result<Vec<WatchtowerFinding>, WatchtowerError>`)
  - `#[cfg(not(target_arch = "wasm32"))] pub fn pq_tls_key_exchange_preferred() -> bool`

## 3. Dependencies (with Exact Versions)
- `basepass-core.workspace = true` (Wave 1 `VaultItem`, `ItemId`, `strength::estimate_password_strength` backed by `zxcvbn = "3.1.2"`, `uri::registrable_domain`, `uri::extract_primary_domain`, `uri::MatchMode`)
- `basepass-crypto.workspace = true` (Wave 1 `SecretString`, `ExposeSecret`)
- `blake3.workspace = true` (`"1.8.9"`, `features = ["zeroize"]`, ephemeral keyed digest for password reuse grouping)
- `getrandom.workspace = true` (`"0.4.4"`; adds `features = ["wasm_js"]` under `target_arch = "wasm32"`, fresh per-audit reuse salt)
- `hex = "0.4.3"` (hex encoding for opaque reuse group IDs and HIBP SHA-1 prefix/suffix)
- `serde.workspace = true` (`"1.0.230"`, `features = ["derive"]`)
- `serde_json.workspace = true` (`"1.0.157"`, bundled 2FA directory JSON parsing)
- `subtle.workspace = true` (`"2.6.1"`, constant-time suffix comparison in `hibp`)
- `thiserror.workspace = true` (`"2.0.21"`)
- `url = "2.5.9"` (aligned with `basepass-core`; WHATWG URL parsing for `http://` detection, host extraction, and HIBP base URL validation)
- `zeroize.workspace = true` (`"1.9.2"`, zeroizing ephemeral salts, BLAKE3 hashers, and SHA-1 digests/suffixes)
- `reqwest = { version = "0.13.5", default-features = false, features = ["rustls", "http2"], optional = true }` (`hibp` feature only)
- `rustls = { version = "0.23.49", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum", "std", "tls12"], optional = true }` (`hibp` feature only, `cfg(not(target_arch = "wasm32"))`, enforces PQ `X25519MLKEM768` TLS)
- `sha1 = { version = "0.11.0", features = ["zeroize"], optional = true }` (`hibp` feature only; strictly confined to `src/hibp/mod.rs`)
- Dev-dependency (`cfg(not(target_arch = "wasm32"))`): `tokio.workspace = true` (`"1.54.2"`, local TCP mock HIBP server and `#[tokio::test]`)

Note: `zxcvbn 3.1.2` is invoked directly via Wave 1's `basepass_core::strength::estimate_password_strength` rather than duplicating strength wrapper logic, matching Section 4 ("import these exact paths and types and NEVER define duplicates").

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - `basepass-core` (`crates/basepass-core/src/{lib.rs,ids.rs,item/mod.rs,item/common.rs,item/types.rs,strength/mod.rs,uri/mod.rs,uri/domain.rs,uri/matcher.rs,passkey/mod.rs,passkey/stored.rs}`): `VaultItem`, `ItemMetadata`, `ItemPayload`, `ItemContent`, `LoginItem`, `CardItem`, `LoginUri`, `PasswordHistoryEntry`, `SecureNoteItem`, `NoteFormat`, `ItemId`, `VaultId`, `estimate_password_strength`, `StrengthReport`, `StrengthScore::as_u8`, `registrable_domain`, `extract_primary_domain`, `MatchMode`, `TotpSecret::from_otpauth_uri`, `StoredPasskey`, `PasskeyAlgorithm`, `BackupFlags`.
  - `basepass-crypto` (`crates/basepass-crypto/src/{lib.rs,secret.rs}`): `SecretString`, `SecretBytes`, `ExposeSecret`, `secret_bytes`, `ItemType`.
  - `reqwest 0.13.5` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/reqwest-0.13.5/{Cargo.toml,src/lib.rs,src/tls.rs,src/redirect.rs,src/async_impl/client.rs,src/async_impl/request.rs,src/async_impl/response.rs,src/wasm/client.rs}`): `Client::builder()`, `user_agent`, `tls_backend_rustls`, `tls_version_min`, `tls::Version::TLS_1_2`, `https_only`, `timeout`, `redirect`, `redirect::Policy::none()`, `Client::get`, `RequestBuilder::header`, `send`, `Response::status`, `Response::text`.
  - `rustls 0.23.49` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rustls-0.23.49/{Cargo.toml,src/crypto/aws_lc_rs/mod.rs,src/crypto/aws_lc_rs/pq/mod.rs}`): `prefer-post-quantum` feature, `rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS` (with `X25519MLKEM768` first), `rustls::NamedGroup::X25519MLKEM768`.
  - `sha1 0.11.0` & `digest 0.11.3` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/{sha1-0.11.0/Cargo.toml,sha1-0.11.0/src/lib.rs,sha1-0.11.0/src/block_api.rs,sha1-0.11.0/README.md,digest-0.11.3/Cargo.toml,digest-0.11.3/src/digest.rs}`): `Sha1::new()`, `Digest::update`, `Digest::finalize`, `zeroize` feature (`Drop` zeroization on `Sha1Core` and `block-buffer`).
  - `blake3 1.8.9` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/blake3-1.8.9/src/lib.rs`): `Hasher::new_keyed`, `Hasher::update`, `Hasher::finalize`, `derive_key`, `Hash::as_bytes`, `impl Zeroize for Hasher` under `zeroize` feature.
  - `hex 0.4.3` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hex-0.4.3/src/lib.rs`): `hex::encode`, `hex::encode_upper`.
  - `getrandom 0.4.4` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/getrandom-0.4.4/src/lib.rs`): `getrandom::fill(&mut [u8])`.
  - `url 2.5.9` (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/url-2.5.9/src/lib.rs`): `Url::parse`, `scheme`, `host`, `Host::{Domain, Ipv4, Ipv6}`.
- **Assumed / unverified:**
  - None on crate APIs (compilation and test execution are deferred to the Wave 2 integrator per Section 1 Swarm Rules).

## 5. Tests Written
- **Unit tests in `src/directory/mod.rs`:**
  - `bundled_directory_parses_cleanly_without_duplicates` — proves bundled JSON parses cleanly with >=100 unique lowercase services, non-empty methods, and HTTPS docs URLs.
  - `lookup_matches_exact_subdomains_aliases_and_more_specific_hosts` — proves exact, subdomain, alias, and specificity lookup (`aws.amazon.com` vs `amazon.com`) plus public-suffix rejection.
  - `malformed_json_returns_directory_error` — proves malformed JSON and invalid entries return `WatchtowerError::Directory`.
- **Unit tests in `src/offline/mod.rs`:**
  - `civil_date_conversion_matches_known_epoch_dates` — proves exact proleptic Gregorian calendar arithmetic including leap day `2024-02-29` and `2026-12-30`.
  - `insecure_http_uri_distinguishes_remote_from_loopback_and_https` — proves remote `http://` is flagged while `https://`, `localhost`, `127.0.0.1`, `[::1]`, and `androidapp://` are allowed.
  - `weak_password_check_uses_contextual_user_inputs` — proves `zxcvbn` penalizes passwords reusing item title/username/domain.
  - `reused_passwords_share_salted_group_id_and_never_leak_plaintext` — proves keyed BLAKE3 reuse grouping and zero plaintext leakage in JSON/`Debug`.
  - `aged_password_prefers_password_history_timestamp` — proves `password_history` rotation timestamps take precedence over item metadata timestamps.
  - `card_expiry_detects_expired_expiring_soon_and_healthy_cards` — proves expired (`expired: true`), within-horizon (`expired: false`), and future cards.
  - `missing_two_factor_skipped_when_totp_configured` — proves logins with TOTP on 2FA-capable domains are not flagged.
  - `trashed_items_are_excluded_from_audit_and_match_mode_never_ignored` — proves trashed items and `MatchMode::Never` URIs are skipped.
- **Unit tests in `src/hibp/mod.rs`:**
  - `default_config_uses_frozen_literals` — verifies Section 8.3 URL, header, and User-Agent literals.
  - `sha1_prefix_and_suffix_match_standard_vectors` — verifies FIPS 180-4 SHA-1 split (`5` + `35` uppercase hex).
  - `parse_range_response_filters_zero_padding_and_normalizes_hex` — verifies `:0` dummy filtering and case normalization.
  - `parse_range_response_rejects_malformed_lines` — verifies malformed range lines return `WatchtowerError::InvalidResponse`.
  - `rejects_non_loopback_http_and_invalid_config` — verifies non-loopback `http://`, bad schemes, and blank User-Agent fail closed.
  - `rustls_prefers_post_quantum_x25519_mlkem768` — verifies `rustls` PQ key exchange is preferred.
- **Integration tests in `tests/offline_audit.rs` (Done-When #1):**
  - `offline_audit_detects_all_six_hygiene_issues_with_zero_network_calls` — verifies all 6 offline hygiene checks in one audit, deterministic severity ordering, JSON roundtrip, and zero secret leakage.
  - `offline_audit_passkey_satisfies_two_factor_requirement` — verifies stored passkey satisfies MFA on 2FA-capable domains.
  - `offline_audit_empty_and_healthy_vaults_score_100` — verifies 100 health score on empty/clean vaults.
  - `offline_audit_custom_thresholds_and_merge_findings` — verifies custom config thresholds and merging HIBP findings into an offline report.
  - `reuse_group_ids_use_ephemeral_per_audit_salt` — verifies per-audit CSPRNG salting of reuse group IDs.
- **Integration tests in `tests/hibp_mock.rs` (Done-When #2 & #3):**
  - `check_password_sends_only_5_char_prefix_sets_add_padding_and_detects_breach` — proves only `/range/{PREFIX5}` is sent, `Add-Padding: true` and `User-Agent: BasePass-Watchtower/0.1` headers are present, and neither plaintext nor 35-char suffix appears on the wire.
  - `check_password_ignores_zero_padded_dummy_hash_match` — proves exact suffix matches with `:0` count are ignored.
  - `audit_items_deduplicates_prefixes_and_skips_trashed_items` — proves local 5-char prefix deduplication across multiple items and Trash exclusion.
  - `empty_password_makes_zero_network_calls_and_errors_surface_cleanly` — proves empty password skips network, HTTP 429 yields `WatchtowerError::Http`, and malformed bodies yield `WatchtowerError::InvalidResponse`.
  - `post_quantum_tls_is_active_and_sha1_is_strictly_confined_to_hibp_module` — proves `X25519MLKEM768` preference and scans `src/` to verify `sha1` is imported strictly in `src/hibp/mod.rs`.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - **Keyed password-reuse grouping:** 256-bit `BLAKE3` (`blake3 1.8.9`, `features = ["zeroize"]`) keyed with an ephemeral 256-bit CSPRNG salt per audit run (`getrandom 0.4.4`).
  - **HIBP HTTPS transport:** `reqwest 0.13.5` over `rustls 0.23.49` with `aws_lc_rs` and `prefer-post-quantum` (`X25519MLKEM768` first in `DEFAULT_KX_GROUPS`, TLS 1.2+ minimum, zero OpenSSL).
- **Still classical (with reasons):**
  - **SHA-1 5-character k-anonymity prefix (`sha1 0.11.0`, `features = ["zeroize"]`, strictly confined to `crates/basepass-watchtower/src/hibp/mod.rs`):** Mandated by the external Have I Been Pwned Pwned Passwords v3 Range API (`GET /range/{PREFIX5}`). Never used for any vault cryptography, key derivation, or storage integrity.

## 7. Requests for Unowned Files
1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   Add `basepass-watchtower` so downstream Wave 2/3 crates (`basepass-app`, `basepass-cli`) can reference it via `basepass-watchtower.workspace = true`:
   ```toml
   basepass-watchtower = { path = "crates/basepass-watchtower" }
   ```
2. **Integrator verification checklist for `basepass-watchtower`:**
   - `cargo test -p basepass-watchtower` (default `hibp` feature: offline + mocked HIBP tests)
   - `cargo test -p basepass-watchtower --no-default-features` (offline-only tests)
   - `cargo check -p basepass-watchtower --no-default-features --target wasm32-unknown-unknown` (`wasm32`-cleanliness)
   - `cargo clippy -p basepass-watchtower --all-targets -- -D warnings`
3. **Private Base project constants (`app_id` / publishable key / issuer):**
   - N/A for `basepass-watchtower` — per Section 6.3 this crate has no `privatebase` dependency and performs no Private Base client initialization, control-plane calls, or auth-issuer wiring. Confirmed zero placeholder Private Base IDs, publishable keys, or secret keys exist anywhere in `crates/basepass-watchtower`.
