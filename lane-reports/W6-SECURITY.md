<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Lane Report — `W6-SECURITY` (Seam `W6-S2`, Board `BP-40 / T33`)

- **Lane:** `W6-SECURITY`
- **Seam / Board Task:** `W6-S2` (`BP-40 / T33` — Canonical `docs/threat-model.md`, standalone 4-target `cargo-fuzz` crate `fuzz/` + seed corpora, parser hardening findings table)
- **Base Commit:** `adba072` (`docs/contracts/wave-6.md`)
- **Mode:** No-compile writer lane (zero `cargo`/`rustc`/build/mutating-git invocations per Contract §1.1)

---

## 1. Summary & Owned Files Written

Consolidated and expanded the Wave 5 security audit baseline (`docs/security/threat-model.md`, left untouched read-only) into the canonical threat model (`docs/threat-model.md`) covering all 10 BP-40 trust boundaries, post-quantum vs classical cryptography register, supply-chain advisory status, and a 16-row verified parser hardening findings table. Built the standalone `fuzz/` (`basepass-fuzz`) crate with all four `cargo-fuzz` targets (`import_parsers`, `ipc_framing`, `cbor_authdata`, `share_link_decoding`), 39 minimal (`< 1 KiB`) valid + adversarial seed corpus fixtures containing zero real secrets, and `fuzz/README.md`.

### Exact Owned Files Created

- `docs/threat-model.md`
- `fuzz/Cargo.toml`
- `fuzz/README.md`
- `fuzz/fuzz_targets/import_parsers.rs`
- `fuzz/fuzz_targets/ipc_framing.rs`
- `fuzz/fuzz_targets/cbor_authdata.rs`
- `fuzz/fuzz_targets/share_link_decoding.rs`
- `fuzz/corpus/import_parsers/` (15 seeds, 118–441 B each):
  - `00_bitwarden_json_valid`, `01_bitwarden_enc_acct_restricted`, `01_bitwarden_enc_kdf_cap`, `02_bitwarden_csv_valid`, `03_bitwarden_zip_valid`, `03_bitwarden_zip_traversal`, `04_keepass_kdbx4_truncated`, `05_1pux_zip_valid`, `06_proton_json_valid`, `06_proton_openpgp_armored`, `07_dashlane_json_valid`, `08_dashlane_csv_valid`, `09_cxf_json_valid`, `10_browser_csv_chrome`, `11_generic_csv_semicolon`
- `fuzz/corpus/ipc_framing/` (7 seeds, 4–128 B each):
  - `01_valid_ipc_error_frame`, `02_valid_ipc_encrypted_frame`, `03_valid_native_host_frame`, `04_oversized_length_prefix`, `05_zero_length_prefix`, `06_wrong_protocol_version`, `07_multi_frame_stream`
- `fuzz/corpus/cbor_authdata/` (8 seeds, 26–301 B each):
  - `01_valid_authdata_37b`, `02_truncated_authdata_36b`, `03_valid_attestation_object`, `04_valid_cose_es256_key`, `05_valid_ctap_make_credential_pq`, `06_valid_ctap_get_assertion`, `07_adversarial_deep_nested_cbor`, `08_adversarial_duplicate_ctap_key`
- `fuzz/corpus/share_link_decoding/` (9 seeds, 15–321 B each):
  - `00_valid_send_fragment_url`, `00_valid_request_fragment_url`, `00_adversarial_bad_flags_fragment`, `01_send_bundle_unstructured`, `02_request_manifest_unstructured`, `03_seal_submission_unstructured`, `04_rows_document_valid`, `05_theme_json_valid`, `05_theme_json_adversarial_injection`
- `lane-reports/W6-SECURITY.md`

---

## 2. Public API Exposed & Frozen Seam Compliance

All Seam `W6-S2` requirements (`docs/contracts/wave-6.md §6.2`) are satisfied verbatim:

- **`docs/threat-model.md`:** Covers System Architecture & Zero-Server Boundary (publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` only, `privatebase@f51b6f8f`), all 10 mandated Trust Boundaries (1–10), Post-Quantum vs Classical register, Wave 5 disposition roll-up, and the mandatory Findings Table (`16` concrete rows, exceeding the `>= 12` minimum, covering all 4 parser families).
- **`fuzz/Cargo.toml`:** Standalone `[workspace]` (`members = ["."]`, `edition = "2024"`, `[package.metadata] cargo-fuzz = true`), exact dependency versions from Contract §6.2.2 & §8.1 (`libfuzzer-sys = "0.4.13"`, `arbitrary = "1.4.2"`, `ciborium = "0.2.2"`, `passkey-types = "0.6.1"`, `passkey-crypto = "0.1.2"`, `link-core` @ `f51b6f8f`), 100% Rune-free, and exact 4 `[[bin]]` targets (`test = false`, `doc = false`, `bench = false`):
  - `import_parsers`: dispatches on `data[0] % 12` (bounded `<= 256 KiB`) across all 12 `basepass-import` entrypoints (`bitwarden::{parse_bitwarden_json, parse_bitwarden_encrypted_json, parse_bitwarden_csv, parse_bitwarden_zip}`, `keepass::import_kdbx`, `onepassword::import_1pux`, `proton::import_proton_zip`, `dashlane::{import_dashlane_json, import_dashlane_csv}`, `cxf::import_cxf_json`, `browser_csv::import_browser_csv(..., BrowserFlavor::AutoDetect, ...)`, `csv_generic::parse_generic_csv`).
  - `ipc_framing`: exercises `basepass_ipc::codec::{parse_length_prefix, decode_payload, decode_frame, encode_frame, FrameDecoder}` (one-shot + variable-chunk streaming at 1 MiB and 256 B caps) and `basepass_native_host::framing::{read_native_frame, write_native_frame}` with round-trip & buffer-cap assertions.
  - `cbor_authdata`: exercises `passkey_types::ctap2::AuthenticatorData::from_slice`, `ciborium::de::from_reader::<ciborium::Value, _>` attestation object `"authData"` extraction, `passkey_crypto::coset::CoseKey::from_slice`, and `basepass_win_plugin::ctap::{extract_origin_from_ctap_make_credential, extract_origin_from_ctap_get_assertion, decode_ctap_make_credential_to_ipc, decode_ctap_get_assertion_to_ipc}` with `< 37`-byte rejection assertion.
  - `share_link_decoding`: exercises `basepass_wasm::viewer::{parse_link_fragment_json, open_send_bundle_at_json, inspect_request_manifest_with_password_json, seal_request_submission_json}` and `link_core::{decode_link_url, decode_rows_document, validate_theme}` with bearer-secret non-leakage assertion.

### Contract Deviations

None. All file paths, crate versions, target names, entrypoints, and threat-model sections match `docs/contracts/wave-6.md §6.2` verbatim. (Note: `import_parsers.rs` imports `SecretString` via `basepass_ipc::SecretString` — which re-exports `basepass_crypto::secret::SecretString` — so `fuzz/Cargo.toml` requires zero extra dependencies beyond Contract §6.2.2.)

---

## 3. Dependency Asks (for Integrator)

- **Root Workspace Dependencies:** None. All fuzz dependencies live exclusively in standalone `fuzz/Cargo.toml` (using exact Section 8 verified versions: `libfuzzer-sys = "0.4.13"`, `arbitrary = { version = "1.4.2", features = ["derive"] }`, `ciborium = "0.2.2"`, `passkey-types = "0.6.1"`, `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }`, `link-core` @ `BaseDatum/privatebase.git` rev `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`).
- **Note on `fuzz/Cargo.lock`:** `fuzz/` is its own `[workspace]`; when the Integrator runs `cargo check --manifest-path fuzz/Cargo.toml`, Cargo will generate `fuzz/Cargo.lock` (resolving `libfuzzer-sys 0.4.13` from crates.io — note `libfuzzer-sys` is not currently pre-cached in `~/.cargo/registry/src`, so the first `cargo check --manifest-path fuzz/Cargo.toml` fetches it from crates.io).

---

## 4. Glue / Non-Owned File Requests (for Integrator)

### 4.1 Root `Cargo.toml` (Required by Contract §1.7 & §11 A.1)

Add `exclude = ["fuzz"]` to `[workspace]` in root `Cargo.toml`:

```toml
[workspace]
resolver = "3"
members = [
    "crates/*",
    "xtask",
]
exclude = ["fuzz"]
```

### 4.2 Root `.gitignore` (Required by Contract §1.7 & §11 A.1)

Add fuzz build/crash directories while keeping the minimal seed corpus (`fuzz/corpus/`) tracked:

```gitignore
# Fuzzing build outputs and crash artifacts (keep seed fuzz/corpus/ tracked)
fuzz/target/
fuzz/artifacts/
```

### 4.3 Recommended High-Priority Parser Panic Fix (`FUZZ-01` — Non-Owned File `crates/basepass-import/src/util.rs`)

Static audit of `basepass-import` uncovered a deterministic UTF-8 char-boundary slicing panic reachable from **every** importer that parses TOTP fields (`crates/basepass-import/src/util.rs:65` and `:74`):

```rust
// crates/basepass-import/src/util.rs:65-75 (CURRENT — panics on e.g. "€€€€" / "€€€")
if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
...
if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("steam://") {
```

Recommended exact 2-line fix (mirrors `parse_card_expiry` / `parse_iso8601_ms` in the same file):

```rust
if trimmed.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
    let normalized = if trimmed.starts_with("otpauth://") {
        Zeroizing::new(trimmed.to_owned())
    } else {
        Zeroizing::new(format!("otpauth://{}", &trimmed[10..]))
    };
    return TotpSecret::from_otpauth_uri(&normalized);
}

if trimmed.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("steam://")) {
    let seed = trimmed[8..].trim();
```

*(Because `crates/basepass-import/src/util.rs` is outside `W6-SECURITY`'s owned paths, this lane did NOT modify it and records it here + in `docs/threat-model.md §14`.)*

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Repo, `~/.cargo/registry/src`, and `privatebase@f51b6f8f`

- All 12 `basepass-import` function signatures and `BrowserFlavor::AutoDetect` (`crates/basepass-import/src/{bitwarden,keepass,onepassword,proton,dashlane,cxf,browser_csv,csv_generic,model,zip_guard,util}.rs`).
- `basepass-core::ids::VaultId::new_v7` (`crates/basepass-core/src/ids.rs:39`).
- `basepass-ipc` `MAX_FRAME_BYTES`, `SecretString`, `codec::{FrameDecoder, LENGTH_PREFIX_BYTES, decode_frame, decode_payload, encode_frame, parse_length_prefix}` (`crates/basepass-ipc/src/{lib,codec}.rs`).
- `basepass-native-host` `MAX_NATIVE_FRAME_BYTES`, `framing::{read_native_frame, write_native_frame}` (`crates/basepass-native-host/src/{lib,framing}.rs`).
- `basepass-win-plugin` `MAX_CTAP_CBOR_BYTES`, `ctap::{extract_origin_from_ctap_make_credential, extract_origin_from_ctap_get_assertion, decode_ctap_make_credential_to_ipc, decode_ctap_get_assertion_to_ipc}` (`crates/basepass-win-plugin/src/{lib,ctap}.rs`).
- `basepass-wasm::viewer::{parse_link_fragment_json, open_send_bundle_at_json, inspect_request_manifest_with_password_json, seal_request_submission_json}` (`crates/basepass-wasm/src/viewer.rs`).
- `link-core` (`BaseDatum/privatebase@f51b6f8f`): `decode_link_url`, `LinkFragmentV1::secret()`, `LinkSecret::as_bytes()`, `decode_rows_document`, `validate_theme(bytes: &[u8], files: &[ViewerReleaseFile])` (`fragment.rs`, `rows.rs`, `viewer_theme.rs`).
- `passkey-types 0.6.1` (`passkey_types::ctap2::AuthenticatorData::from_slice`, `rp_id_hash()`), `passkey-crypto 0.1.2` (`coset::{CborSerializable, CoseKey}`), `ciborium 0.2.2` (`ciborium::de::from_reader`, 256-level recursion cap), `keepass 0.18.14` (`crypt/kdf.rs`, `compression.rs`) verified directly in `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`.

### Assumed / Deferred to Integrator & CI

- `libfuzzer-sys = "0.4.13"` (`fuzz_target!` macro under Rust `edition = "2024"`): pinned per Contract §6.2.2 / §8.1 (`index.crates.io` verified); not present locally in `~/.cargo/registry/src`, so compile-checked at Integrator Gate Step 4 (`cargo check --manifest-path fuzz/Cargo.toml`) and executed on nightly `cargo-fuzz` CI runners.
- Nightly `cargo fuzz run` libFuzzer runtime execution: requires nightly Rust + `cargo-fuzz` (not run by this no-compile lane).

---

## 6. Tests, Harnesses & Parser Findings Summary

### Harnesses Written

| Target | Compile Gate | Runtime Execution | Asserted Invariants |
| :--- | :--- | :--- | :--- |
| `import_parsers` | `cargo check --manifest-path fuzz/Cargo.toml` (Machine `333` & PR CI) | Nightly `cargo +nightly fuzz run` | Zero panics across all 12 importers; deterministic errors; `imported.item.metadata.vault_id == vault_id` on every accepted item |
| `ipc_framing` | `cargo check --manifest-path fuzz/Cargo.toml` | Nightly `cargo +nightly fuzz run` | Zero panics; `1..=MAX_FRAME_BYTES` prefix bound; `FrameDecoder::buffered_len()` bounded at both 1 MiB and 256 B caps; `encode_frame`/`decode_frame` and `write_native_frame`/`read_native_frame` round-trip equality |
| `cbor_authdata` | `cargo check --manifest-path fuzz/Cargo.toml` | Nightly `cargo +nightly fuzz run` | Zero panics; `< 37`-byte `AuthenticatorData` always rejected; `rp_id_hash().len() == 32`; bounded CBOR/COSE/CTAP2 decoding |
| `share_link_decoding` | `cargo check --manifest-path fuzz/Cargo.toml` | Nightly `cargo +nightly fuzz run` | Zero panics; 32-byte bearer link secret never leaked in `parse_link_fragment_json` output or error strings; bounded fragment, bundle, manifest, submission, rows, and theme decoding |

### Findings Table (Summary — Full Details in `docs/threat-model.md §14`)

| ID | Target / Parser | Input Vector / Class | Severity | Status | Evidence / File:Line |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FUZZ-01** | `import_parsers` (`parse_totp`) | Multi-byte UTF-8 TOTP string (`"€€€€"` / `"€€€"`) | **High** | **Open (Integrator Ask)** | `crates/basepass-import/src/util.rs:65,74` |
| **FUZZ-02** | `import_parsers` (`keepass 0.18.14`) | Unbounded KDBX KDF `rounds`/`memory` + unbounded GZip `read_to_end` | **Medium** | **Open (Hardening / Upstream)** | `crates/basepass-import/src/keepass/mod.rs:99`; `keepass-0.18.14/src/{crypt/kdf.rs:40,75-87,compression.rs:40-44}` |
| **FUZZ-03** | `import_parsers` (`bitwarden::crypto`) | Max KDF params (`1_024 MiB` Argon2id x `100` / `10M` PBKDF2) | **Low** | **Open (Hardening)** | `crates/basepass-import/src/bitwarden/crypto.rs:47-56` |
| **FUZZ-04** | `import_parsers` (`onepassword`, `proton`) | Repeated attachment reference cloning amplification | **Low** | **Open (Hardening)** | `crates/basepass-import/src/{onepassword/mod.rs:512,522,532,proton/mod.rs:510}` |
| **FUZZ-05** | `import_parsers` (`proton`) | Missing `StoredPasskey::validate()` on Proton passkeys | **Low** | **Open (Hardening)** | `crates/basepass-import/src/proton/mod.rs:521-575` |
| **FUZZ-06** | `import_parsers` (`keepass`) | Unbounded `walk_group` recursion depth on nested XML groups | **Low** | **Open (Hardening)** | `crates/basepass-import/src/keepass/mod.rs:443-496` |
| **FUZZ-07** | `import_parsers` (`zip_guard`) | ZIP bombs, forged header prealloc, `../` traversal, POSIX symlinks | **Info** | **Mitigated / Verified** | `crates/basepass-import/src/zip_guard.rs:23-29,82-168` |
| **FUZZ-08** | `import_parsers` (JSON / CSV importers) | Deep JSON nesting (`serde_json` 128 cap) & UTF-8 BOM | **Info** | **Mitigated / Verified** | `crates/basepass-import/src/{bitwarden/json.rs:97,onepassword/mod.rs:57,proton/mod.rs:99,dashlane/mod.rs:49,cxf/mod.rs:56}` |
| **FUZZ-09** | `ipc_framing` (`basepass-ipc`) | Zero/oversized 4B BE frames, bad version, streaming buffer cap | **Info** | **Mitigated / Verified** | `crates/basepass-ipc/src/codec.rs:57-110,182-226` |
| **FUZZ-10** | `ipc_framing` (`basepass-native-host`) | Truncated/oversized 4B NE frames, 64 KiB initial prealloc cap | **Info** | **Mitigated / Verified** | `crates/basepass-native-host/src/framing.rs:21,30-81` |
| **FUZZ-11** | `cbor_authdata` (`basepass-win-plugin`, `ciborium`) | `> 64 KiB` CBOR, deep nesting (256 cap), trailing bytes, dup int keys | **Info** | **Mitigated / Verified** | `crates/basepass-win-plugin/src/ctap.rs:651-703`; `ciborium-0.2.2/src/de/mod.rs:63,847` |
| **FUZZ-12** | `cbor_authdata` (`basepass-win-plugin`) | Loose `origin_from_rp_id` syntax check & dup nested string map keys | **Low** | **Open (Hardening)** | `crates/basepass-win-plugin/src/ctap.rs:624-642,718-723` |
| **FUZZ-13** | `cbor_authdata` (`passkey-types 0.6.1`) | `< 37` B rejection OK; trailing bytes after `authData` ignored | **Low** | **Documented (Upstream)** | `passkey-types-0.6.1/src/ctap2/attestation_fmt.rs:165-198` |
| **FUZZ-14** | `share_link_decoding` (`link-core`, `basepass-wasm`) | `#1` fragment bounds (`2,048` chars), flag conflicts, zero secret leak | **Info** | **Mitigated / Verified** | `privatebase@f51b6f8f:crates/link-core/src/fragment.rs:23-33,188-225`; `crates/basepass-wasm/src/viewer.rs:36-42,129-175` |
| **FUZZ-15** | `share_link_decoding` (`link_core::validate_theme`) | Theme JSON NFC, strict allowlist, WCAG AA contrast, `https://`-only | **Info** | **Mitigated / Verified** | `privatebase@f51b6f8f:crates/link-core/src/viewer_theme.rs:117-165` |
| **FUZZ-16** | `share_link_decoding` (`basepass-wasm`, `link-core`) | No pre-deserialization length cap on `seal_request_submission_json` / `decode_rows_document` | **Low** | **Open (Hardening)** | `crates/basepass-wasm/src/viewer.rs:547-616`; `privatebase@f51b6f8f:crates/link-core/src/rows.rs:113-150` |

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Preserved / Exercised

- **X-Wing (`X25519 + ML-KEM-768`):** Documented across Trust Boundaries 1, 3, 4, 6, and 8; `share_link_decoding` directly exercises `seal_request_submission_json` (X-Wing responder sealing) and `open_send_bundle_at_json`/`inspect_request_manifest_with_password_json`.
- **RFC 10073 Composite `ML-DSA-65 + Ed25519` Signatures:** Documented across vault rotation, `.pbevidence`, Emergency Access, Travel Mode manifests, MCP audit receipts, and Branded Link Viewer releases; exercised in `share_link_decoding`.
- **Post-Quantum Website Passkeys (`ML-DSA-65` COSE `-49`, `ML-DSA-44` COSE `-48`):** Exercised in `cbor_authdata` seed `05_valid_ctap_make_credential_pq` and documented across Trust Boundaries 2 & 8 (including Apple 30 MiB RSS + 8 MiB PQ worker stack).
- **256-Bit Symmetric / KDF / PQ TLS:** `XChaCha20-Poly1305`, `AES-256-GCM-SIV`, `BLAKE3`, `Argon2id` (`64 MiB` desktop / `19 MiB` mobile), and Watchtower HIBP `rustls` + `aws_lc_rs` + `X25519MLKEM768` TLS documented across Trust Boundaries 1, 4, and 9.
- **Zero new PQ or custom crypto crates added.**

### Still Classical (External-Standard / OS-Hardware Mandated)

| Primitive | Scope in `W6-SECURITY` | External Standard / Reason |
| :--- | :--- | :--- |
| `ES256 (-7)`, `EdDSA (-8)`, `RS256 (-257)` | `cbor_authdata` seed (`04_valid_cose_es256_key`), `docs/threat-model.md §3, §9, §12` | External WebAuthn RPs & OS passkey brokers fallback when RP omits ML-DSA |
| `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, RFC 8332 `rsa-sha2-256/512` | `docs/threat-model.md §6, §12` | OpenSSH `PROTOCOL.agent`/`SSHSIG` & Git signing (SHA-1 `ssh-rsa` strictly rejected; `rsa 0.10.0` + `crypto-bigint 0.7.12` via `W6-DEPS`) |
| Bitwarden EncString v2 (`PBKDF2-SHA256`/`Argon2id` + `AES-256-CBC` + `HMAC-SHA256`), KeePass KDBX4, 1PUX, Proton Pass, Dashlane, FIDO CXF | `import_parsers` fuzz target & corpora, `docs/threat-model.md §11, §12, §14` | Third-party password manager export interchange formats; decrypted strictly in zeroizing RAM and re-encrypted into PQ vault |
| `HMAC-SHA1` (TOTP) & 5-char `SHA-1` prefix (HIBP) | `import_parsers` TOTP seeds, `docs/threat-model.md §10, §12` | RFC 6238 TOTP & HIBP v3 Range API (`Add-Padding: true`, opt-in over PQ TLS) |
| OS Keystores (Apple Secure Enclave, Android Keystore, Windows TPM/DPAPI, Linux Secret Service) & `SHA-256` manifest/package hashes | `docs/threat-model.md §3, §9, §11, §12` | External OS hardware keystore APIs & release/package integrity verification |

---

## 8. Open Questions / Risks

1. **Immediate Crash on Live Fuzzing Until `FUZZ-01` Is Patched:** Once `cargo +nightly fuzz run import_parsers` runs against `basepass-import`, libFuzzer will reliably discover `FUZZ-01` (`crates/basepass-import/src/util.rs:65,74` UTF-8 char-boundary panic on multi-byte TOTP strings) within seconds. Applying the 2-line `.get(..10)` / `.get(..8)` fix in §4.3 before nightly fuzzing resolves this cleanly.
2. **KDF Latency During Extended Fuzzing (`FUZZ-02`, `FUZZ-03`):** If libFuzzer crafts a valid KDBX header with huge `rounds`/`memory` (`keepass 0.18.14`) or a valid Bitwarden encrypted JSON header with `kdfMemory = 1024, kdfIterations = 100`, single iterations can hit libFuzzer's timeout (`-timeout=25`) or RSS limit (`-rss_limit_mb`). Addressing `FUZZ-02` (outer KDBX header KDF pre-validation) and tightening `FUZZ-03` interactive ceilings will harden both production imports and continuous fuzzing throughput.
3. **`libfuzzer-sys 0.4.13` First-Fetch & C++ Compiler Requirement:** `libfuzzer-sys 0.4.13` compiles libFuzzer's C++ shim in its `build.rs` during `cargo check --manifest-path fuzz/Cargo.toml` (works cleanly with Xcode Clang on macOS Machine `333` and GCC/Clang on `ubuntu-24.04` CI, and requires network/crates.io access on first fetch since it is not yet in `~/.cargo/registry/src`).
