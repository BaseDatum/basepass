# Lane Report: W1-GEN

**Task:** BP-13 (T6) — `basepass-core` generator, strength estimation, TOTP/HOTP/Steam, and QR matrix output
**Owned paths:** `crates/basepass-core/src/generator/**`, `crates/basepass-core/src/strength/**`, `crates/basepass-core/src/totp/**`, `crates/basepass-core/src/qr/**`
**Status:** Complete (uncompiled per wave-1 writer rules)

---

## Files Written

- `crates/basepass-core/src/generator/mod.rs` — public facade, `GeneratorError`, `GeneratorConfig`, `GeneratedSecret`, `generate()`, and unit/distribution tests
- `crates/basepass-core/src/generator/rng.rs` — `OsRng` (`getrandom 0.4.4`), modulo-bias-free `uniform_index` rejection sampler, unbiased Fisher-Yates `shuffle`, and boundary rejection tests
- `crates/basepass-core/src/generator/password.rs` — `PasswordConfig`, character-class pools (`UPPERCASE`, `LOWERCASE`, `DIGITS`, `DEFAULT_SYMBOLS`, `AMBIGUOUS_CHARS`), ambiguity filtering, minimum per-class guarantees, `generate_password()`
- `crates/basepass-core/src/generator/passphrase.rs` — `Wordlist` (EFF Large 7,776, EFF Short 1,296, EFF Short Autocomplete 1,296), `WordCasing`, `PassphraseConfig`, `generate_passphrase()`
- `crates/basepass-core/src/generator/pin.rs` — `PinConfig`, `generate_pin()`
- `crates/basepass-core/src/strength/mod.rs` — offline `zxcvbn 3.1.2` wrapper (`StrengthScore`, `CrackTimeDisplay`, `StrengthFeedback`, `StrengthReport`, `estimate_password_strength()`, `estimate_str_strength()`)
- `crates/basepass-core/src/totp/mod.rs` — Seam S5 `TotpSecret`, `TotpCode`, `TotpAlgorithm`, `TotpError` on `totp-rs 6.0.0`, plus RFC 4226 HOTP, RFC 6238 SHA1/256/512, Steam Guard, `otpauth://` import/export, and constant-time verify
- `crates/basepass-core/src/qr/mod.rs` — `fast_qr 0.15.0` wrapper (`QrMatrix`, `ErrorCorrection`, `QrModuleKind`, `QrError`), zeroizing on drop, redacted `Debug`, `encode_totp()`, center-cutout helper, pure-Rust Unicode half-block and ASCII renderers

---

## Public API Exposed

### `basepass_core::generator`
- Constants: `UPPERCASE`, `LOWERCASE`, `DIGITS`, `DEFAULT_SYMBOLS`, `AMBIGUOUS_CHARS`, `MAX_PASSWORD_LENGTH`, `MAX_WORD_COUNT`, `MAX_SEPARATOR_LEN`, `MAX_PIN_LENGTH`
- Types: `GeneratorError`, `PasswordConfig`, `Wordlist` (`EffLarge`, `EffShort`, `EffShortAutocomplete`), `WordCasing` (`Lowercase`, `TitleCase`, `Uppercase`), `PassphraseConfig`, `PinConfig`, `GeneratorConfig`, `GeneratedSecret` (redacted `Debug`, `Clone`)
- Functions: `generate(&GeneratorConfig) -> Result<GeneratedSecret, GeneratorError>`, `generate_password(&PasswordConfig) -> Result<SecretString, GeneratorError>`, `generate_passphrase(&PassphraseConfig) -> Result<SecretString, GeneratorError>`, `generate_pin(&PinConfig) -> Result<SecretString, GeneratorError>`
- Methods: `validate(&self)` and `estimated_entropy_bits(&self)` on `PasswordConfig`, `PassphraseConfig`, `PinConfig`, `GeneratorConfig`; `Wordlist::{words, len, is_empty, bits_per_word}`

### `basepass_core::strength`
- Types: `StrengthScore` (`VeryWeak = 0` .. `VeryStrong = 4`, with `as_u8`, `label`, `is_weak`), `CrackTimeDisplay`, `StrengthFeedback`, `StrengthReport` (non-secret, omits matched password token substrings)
- Functions: `estimate_password_strength(&SecretString, &[&str]) -> StrengthReport`, `estimate_str_strength(&str, &[&str]) -> StrengthReport`

### `basepass_core::totp` (Frozen Seam S5)
- Constants: `DEFAULT_DIGITS`, `DEFAULT_PERIOD_SECS`, `STEAM_DIGITS`
- Types:
  - `TotpAlgorithm` (`Sha1`, `Sha256`, `Sha512`, `Steam`; serde uppercase with lowercase aliases)
  - `TotpError` (no secret material or raw URIs in messages)
  - `TotpCode { pub code: SecretString, pub remaining_secs: u32 }` (redacted `Debug`, `Clone`)
  - `TotpSecret` (serde with `SecretBox<[u8]>` Base32/bytes helper, `Clone`, redacted `Debug`)
- Methods on `TotpSecret`:
  - Seam S5 required: `from_otpauth_uri(&str) -> Result<Self, TotpError>`, `to_otpauth_uri(&self) -> SecretString`, `code_at(&self, unix_secs: u64) -> Result<TotpCode, TotpError>`
  - Additional: `new(...)`, `from_base32(...)`, `steam(...)`, `generate(...)`, `code_for_counter(&self, counter: u64) -> Result<SecretString, TotpError>`, `verify_at(&self, code: &str, unix_secs: u64, skew_steps: u16) -> Result<Option<u64>, TotpError>`, `ct_eq(&self, other: &Self) -> bool`, `validate(&self)`, and accessors `algorithm`, `digits`, `period`, `issuer`, `account`, `secret_bytes`, `secret_base32`

### `basepass_core::qr`
- Types: `ErrorCorrection` (`Low`, `Medium`, `Quartile`, `High`), `QrModuleKind` (`Data`, `FinderPattern`, `Alignment`, `Timing`, `Format`, `Version`, `DarkModule`, `Empty`), `QrError`, `QrMatrix` (`Clone`, `ZeroizeOnDrop`, redacted `Debug`)
- Methods on `QrMatrix`: `encode(&[u8], ErrorCorrection)`, `encode_str(&str, ErrorCorrection)`, `encode_secret(&SecretString, ErrorCorrection)`, `encode_totp(&TotpSecret, ErrorCorrection)`, `size()`, `ecc()`, `is_dark(row, col)`, `module_kind(row, col)`, `dark_modules()`, `in_center_cutout(row, col, cutout_modules)`, `to_bool_rows()`, `to_unicode_half_blocks(quiet_zone)`, `to_ascii(quiet_zone)`

---

## Dependencies Used (Exact Versions & Features)

All already declared in `crates/basepass-core/Cargo.toml` by W1-MODEL **except** the `eff-wordlist` -> `diceware_wordlists` swap documented below:

| Crate | Version | Features | Notes |
| :--- | :--- | :--- | :--- |
| `basepass-crypto` | workspace | default | Seam S1 `basepass_crypto::secret::{ExposeSecret, SecretBox, SecretBytes, SecretString, secret_bytes}` |
| `getrandom` | `0.4.4` | default native; `wasm_js` on `wasm32` | Aligned with Private Base; used for unbiased rejection sampling & TOTP keygen |
| `diceware_wordlists` | `1.2.3` | default (none) | **Replaces `eff-wordlist = "1.0.3"`** — see Integrator Request #1 below |
| `zxcvbn` | `3.1.2` | default (or `default-features = false`) | Offline strength estimation; handles `wasm32` natively via `web-sys` |
| `totp-rs` | `6.0.0` | `["zeroize", "otpauth", "steam"]` | Optional: `default-features = false` also works cleanly (we never read system time) |
| `fast_qr` | `0.15.0` | default (none) | Zero mandatory deps, `MIT`, `wasm32`-clean |
| `zeroize` | `1.9.2` (workspace) | `["derive"]` | `Zeroizing`, `Zeroize`, `ZeroizeOnDrop` |
| `serde` | `1.0.230` (workspace) | `["derive"]` | Config/report/TotpSecret serialization |
| `serde_json` | `1.0.157` (workspace) | default | Used in unit tests |
| `thiserror` | `2.0.21` (workspace) | default | Per-module error types |

---

## Crate APIs Verified vs. Assumed

### Verified directly from source
- **`totp-rs 6.0.0`** (local `~/.cargo/registry/src/.../totp-rs-6.0.0/src/{lib,algorithm,builder,error,secret,token,url,rfc,custom_providers}.rs`): verified v6 `Builder`, `Totp`, `Algorithm` (`#[non_exhaustive]`), `TotpError` (`#[non_exhaustive]`), `Secret::{from, as_bytes, try_from_base32, to_base32, PartialEq}`, `Token::to_string`, `Totp::{from_url_unchecked, to_url, generate, check}`.
- **`zxcvbn 3.1.2`** (local `~/.cargo/registry/src/.../zxcvbn-3.1.2/src/{lib,feedback,scoring,time_estimates}.rs`): verified `zxcvbn::zxcvbn`, `Score` (`#[non_exhaustive]` + `From<Score> for u8`), `Entropy::{score, guesses, guesses_log10, crack_times, feedback}`, `CrackTimes` methods, `Feedback::{warning, suggestions}`, and `wasm32` support.
- **`secrecy 0.10.3`** (local `~/.cargo/registry/src/.../secrecy-0.10.3/src/lib.rs`): verified `SecretBox<[u8]>`, `SecretString`, `ExposeSecret`, `Clone` on `SecretSlice<u8>` and `SecretString`, `ZeroizeOnDrop`.
- **`getrandom 0.4.4`** (local `~/.cargo/registry/src/.../getrandom-0.4.4/{Cargo.toml,src/lib.rs}`): verified `getrandom::fill(&mut [u8]) -> Result<(), Error>` and `wasm_js` feature.
- **`base32 0.5.1`** (local `~/.cargo/registry/src/.../base32-0.5.1/src/lib.rs`): verified `Alphabet::Rfc4648 { padding: false }` rejects lowercase and `=` padding, informing our Base32 normalization wrapper.
- **`fast_qr 0.15.0`** (docs.rs exact source `Cargo.toml`, `src/{lib,qr,module,ecl,version}.rs`): verified `QRBuilder::{new, ecl, build}`, `QRCode::{size, Index<usize>}`, `Module::{value, module_type}`, `ModuleType`, `ECL::{L, M, Q, H}`, `QRCodeError::{EncodedData, SpecifiedVersion, SpecifiedMode}`.
- **`eff-wordlist 1.0.3`** (docs.rs exact source `Cargo.toml`, `src/lib.rs`): verified `license = "AGPL-3.0"` and `rand = "0.8"` dependency (disqualifying it under `deny.toml` and `wasm32`).
- **`diceware_wordlists 1.2.3`** (docs.rs exact source `Cargo.toml`, `src/lib.rs`, `build.rs`, `tests/tests.rs`): verified `license = "MIT OR Apache-2.0"`, zero runtime dependencies, `EFF_LONG_WORDLIST` (7,776 words, `"abacus"`..`"zoom"`), `EFF_SHORT_WORDLIST_1` (1,296 words, `"acid"`..`"zoom"`), `EFF_SHORT_WORDLIST_2_0` (1,296 words, `"aardvark"`..`"zucchini"`).
- **Cross-lane seams** (`crates/basepass-crypto/src/secret.rs`, `crates/basepass-core/src/lib.rs`, `crates/basepass-core/src/item/{types,seal,mod}.rs`): verified `TotpSecret` matches `LoginItem`, `LoginItemSer`, and W1-MODEL's `from_otpauth_uri` test (including 80-bit `JBSWY3DPEHPK3PXP`).

### Assumed (not compiled)
- None — every external crate signature and cross-lane seam used was read directly from source. Compilation, clippy, and unit test execution remain for the integrator.

---

## Tests Written

- **`generator::rng::tests` (4 tests):**
  - `rejection_sampling_discards_biased_tail` (verifies `u32::MAX` rejected for `bound = 3`)
  - `rejection_sampling_discards_full_tail_for_non_power_of_two` (verifies `4_294_967_290..=u32::MAX` rejected for `bound = 10`)
  - `uniform_index_handles_zero_and_one`
  - `shuffle_preserves_elements`
- **`generator::tests` (9 tests):**
  - `default_password_meets_all_class_constraints` (200 trials)
  - `password_respects_explicit_minimum_counts` (incl. `exclude_ambiguous` + explicit minimums across 200 trials)
  - `password_rejects_invalid_configurations`
  - `password_supports_custom_symbols_and_disabling_classes`
  - `password_character_distribution_is_unbiased` (26,000 samples, chi-squared test across all 26 letters)
  - `password_positional_distribution_is_unbiased_with_minimums` (5,000 trials, chi-squared across all 10 positions)
  - `eff_wordlists_have_expected_sizes_and_entries`
  - `passphrase_generation_casing_separator_and_number`
  - `passphrase_wordlist_distribution_is_unbiased` (16,000 words across 16 equal bins of EFF Large, chi-squared test)
  - `pin_generation_and_distribution` (10,000 digits, chi-squared across `0..=9`)
  - `generated_secret_debug_is_redacted`
- **`strength::tests` (6 tests):**
  - `empty_password_is_very_weak_and_json_round_trips`
  - `common_password_scores_very_weak_with_feedback`
  - `user_inputs_penalize_contextual_passwords`
  - `report_never_leaks_secret_value`
  - `generated_password_and_passphrase_rate_very_strong`
  - `saturated_long_password_keeps_finite_log10_and_entropy`
- **`totp::tests` (7 tests):**
  - `rfc_4226_appendix_d_hotp_vectors` (all 10 counters `0..=9`)
  - `rfc_6238_appendix_b_totp_vectors_sha1_sha256_sha512` (all 6 timestamps x 3 algorithms = 18 vectors + `remaining_secs` + `verify_at`)
  - `steam_guard_vectors_and_uri_round_trip` (3 verified timestamps + `otpauth://steam/` round-trip)
  - `otpauth_uri_parsing_round_trip_and_edge_cases` (80-bit padded lowercase Google example, SHA-256 8-digit 60s, account-less URI)
  - `otpauth_uri_rejects_invalid_inputs_without_leaking_secret`
  - `serde_json_round_trip_and_redacted_debug`
  - `remaining_secs_window_boundaries`
- **`qr::tests` (6 tests):**
  - `encodes_payload_with_valid_dimensions_and_finder_patterns` (all 4 ECC levels, all three 7x7 finder patterns, bounds safety, `dark_modules` count)
  - `encodes_totp_otpauth_uris_across_algorithms` (SHA-1 & Steam)
  - `rejects_empty_and_oversized_payloads`
  - `center_cutout_is_centered_and_avoids_finder_patterns`
  - `ascii_and_unicode_renderers_preserve_dimensions_and_quiet_zone`
  - `qr_matrix_debug_is_redacted`

---

## Post-Quantum

- **`generator`:** Samples from OS CSPRNG (`getrandom 0.4.4`) with exact unbiased rejection sampling. Supports lengths up to 1,024 characters / 64 EFF Large words (>827 bits classical, >413 bits Grover-adjusted), so high-security master passwords and symmetric secrets comfortably exceed post-quantum 128-bit security margins.
- **`totp`:** Uses symmetric HMAC primitives (`HMAC-SHA256` with 256-bit generated keys and `HMAC-SHA512` with 512-bit generated keys when supported by the relying service), which are unaffected by Shor's algorithm and retain >=128-bit security against Grover's algorithm at 256-bit+ key sizes.
- **`strength` & `qr`:** Offline heuristics (`zxcvbn`) and ISO/IEC 18004 visual matrix encoding (`fast_qr`); contain no cryptographic primitives.

### Still classical
- **TOTP / HOTP (`HMAC-SHA1`, 6-digit / Steam 5-char tokens, `otpauth://` Key URI):** Forced by external standards (**RFC 6238**, **RFC 4226**, Google Authenticator Key URI format, and Valve Steam Guard). Most relying websites only accept HMAC-SHA1 and 160-bit (or legacy 80-bit) seeds; BasePass defaults to SHA-1 for compatibility while supporting SHA-256 and SHA-512 whenever a service offers them.

---

## Requests for Integrator / Other Lanes

1. **Swap `eff-wordlist = "1.0.3"` -> `diceware_wordlists = "1.2.3"` in `crates/basepass-core/Cargo.toml`:**
   - Verified from docs.rs source that `eff-wordlist 1.0.3` is licensed **`AGPL-3.0`** (disallowed by `deny.toml` and incompatible with BasePass's `Apache-2.0 OR MIT` license) and pulls **`rand 0.8` -> `getrandom 0.2`** (without `js`, breaking `cargo check --target wasm32-unknown-unknown -p basepass-core`).
   - Per the wave-1 contract clause ("If a version above does not exist or does not fit, pick the nearest working one and say so in the report"), `generator/passphrase.rs` uses **`diceware_wordlists = "1.2.3"`** (`MIT OR Apache-2.0`, zero runtime dependencies, `wasm32`-clean, exact official EFF Large & Short wordlists).
   - Action for integrator: in `crates/basepass-core/Cargo.toml`, replace `eff-wordlist = "1.0.3"` with `diceware_wordlists = "1.2.3"`.
2. **Optional `totp-rs` feature tightening:** `totp-rs = { version = "6.0.0", default-features = false, features = ["zeroize", "otpauth", "steam"] }` removes `totp-rs`'s unused `std::time::SystemTime` helpers and `migration` module. Our code works identically either with or without `default-features = false`.
3. **Optional `zxcvbn` feature tightening:** `zxcvbn = { version = "3.1.2", default-features = false }` avoids pulling `derive_builder`. Our code works identically either way.
4. **Upstream `fast_qr` zeroize caveat (informational):** `QrMatrix` zeroizes its module buffer on drop, and `TotpSecret::to_otpauth_uri()` returns `SecretString`, but `fast_qr::QRBuilder` internally copies input bytes into a non-zeroizing `Vec<u8>` during `build()`. No action needed for wave 1; noted for security audit completeness.

---

## Decisions Made / Open Questions

- **Legacy 80-bit TOTP secrets accepted:** `TotpSecret::from_otpauth_uri` uses `totp_rs::Totp::from_url_unchecked` plus our own strict validation (non-empty secret, `period >= 1`, `digits` in `6..=8` for SHA1/256/512 or `5` for Steam, no `:` in issuer/account) so real-world 80-bit secrets (including Google's canonical `JBSWY3DPEHPK3PXP` example and W1-MODEL's unit test) succeed rather than failing `totp-rs`'s 128-bit minimum. Newly generated secrets always use RFC 6238 recommended sizes (20/32/64 bytes).
- **Infallible `to_otpauth_uri(&self) -> SecretString`:** Delegates to `totp_rs::Totp::to_url()` when `account` is non-empty, with a spec-compliant fallback when `account` is `None` so Seam S5's infallible signature never panics and round-trips cleanly.
- **No open questions blocking wave-1 integration.**
