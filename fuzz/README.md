<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Parser Fuzzing Suite (`basepass-fuzz`)

Standalone `cargo-fuzz` (`libfuzzer-sys 0.4.13`) crate exercising BasePass's four highest-risk untrusted parser boundaries. Kept in its own `[workspace]` (excluded from the root workspace) so standard `cargo test --workspace` and mobile/WASM builds stay unaffected and 100% Rune-free.

See [`docs/threat-model.md`](../docs/threat-model.md) for the complete trust-boundary analysis and fuzzing/parser-hardening findings register.

---

## Targets

| Target | Entrypoints Fuzzed | Seed Corpus | Key Invariants |
| :--- | :--- | :--- | :--- |
| `import_parsers` | All 12 `basepass-import` parsers (Bitwarden JSON / encrypted JSON / CSV / ZIP, KeePass KDBX, 1Password 1PUX, Proton Pass ZIP/JSON, Dashlane JSON / CSV, FIDO CXF JSON, browser CSV auto-detect, generic CSV) | `fuzz/corpus/import_parsers/` | Zero panics, deterministic error return, bounded in-memory ZIP/KDF handling, vault ID preservation |
| `ipc_framing` | `basepass-ipc::codec::{parse_length_prefix, decode_payload, decode_frame, FrameDecoder}` and `basepass-native-host::framing::{read_native_frame, write_native_frame}` | `fuzz/corpus/ipc_framing/` | Zero panics, `MAX_FRAME_BYTES` (1 MiB) / `MAX_NATIVE_FRAME_BYTES` (1 MiB) enforced before allocation, `FrameDecoder::buffered_len()` bounded after rejection, round-trip stability |
| `cbor_authdata` | `passkey_types::ctap2::AuthenticatorData::from_slice`, `ciborium::de::from_reader`, `passkey_crypto::coset::CoseKey::from_slice`, `basepass_win_plugin::ctap::{extract_origin_from_ctap_make_credential, extract_origin_from_ctap_get_assertion, decode_ctap_make_credential_to_ipc, decode_ctap_get_assertion_to_ipc}` | `fuzz/corpus/cbor_authdata/` | Zero panics, zero infinite loops, strict rejection of `< 37`-byte `authenticatorData` and `> 64 KiB` CTAP CBOR payloads |
| `share_link_decoding` | `basepass_wasm::viewer::{parse_link_fragment_json, open_send_bundle_at_json, inspect_request_manifest_with_password_json, seal_request_submission_json}` and `link_core::{decode_link_url, decode_rows_document, validate_theme}` | `fuzz/corpus/share_link_decoding/` | Zero panics, zero bearer-secret leakage in metadata JSON or error strings, strict `LINK_MAX_URL_CHARS` and theme validation |

---

## Compile Check (Stable Rust — Runs in Default PR CI)

PR CI verifies all four fuzz targets stay type-checked and source-compatible with the workspace without requiring nightly `libFuzzer`:

```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target/fuzz-check \
  cargo check --manifest-path fuzz/Cargo.toml
```

---

## Running `cargo fuzz` (Nightly Rust + `cargo-fuzz`)

Install `cargo-fuzz` and a nightly Rust toolchain on a fuzzing host or nightly CI runner:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

### Bounded Smoke-Fuzz (CI / Pre-Release Check, 30s per Target)

Run from the repository root (passing `--fuzz-dir fuzz` or from inside `fuzz/`):

```bash
cargo +nightly fuzz run --fuzz-dir fuzz import_parsers fuzz/corpus/import_parsers -- -max_total_time=30 -rss_limit_mb=2048
cargo +nightly fuzz run --fuzz-dir fuzz ipc_framing fuzz/corpus/ipc_framing -- -max_total_time=30 -rss_limit_mb=1024
cargo +nightly fuzz run --fuzz-dir fuzz cbor_authdata fuzz/corpus/cbor_authdata -- -max_total_time=30 -rss_limit_mb=1024
cargo +nightly fuzz run --fuzz-dir fuzz share_link_decoding fuzz/corpus/share_link_decoding -- -max_total_time=30 -rss_limit_mb=1024
```

### Continuous / Extended Nightly Fuzzing

```bash
# Example: 10-minute run with 4 parallel workers and AddressSanitizer (default in cargo-fuzz)
cargo +nightly fuzz run --fuzz-dir fuzz import_parsers fuzz/corpus/import_parsers -- -max_total_time=600 -jobs=4 -workers=4 -rss_limit_mb=2048
cargo +nightly fuzz run --fuzz-dir fuzz ipc_framing fuzz/corpus/ipc_framing -- -max_total_time=600 -jobs=4 -workers=4 -rss_limit_mb=1024
cargo +nightly fuzz run --fuzz-dir fuzz cbor_authdata fuzz/corpus/cbor_authdata -- -max_total_time=600 -jobs=4 -workers=4 -rss_limit_mb=1024
cargo +nightly fuzz run --fuzz-dir fuzz share_link_decoding fuzz/corpus/share_link_decoding -- -max_total_time=600 -jobs=4 -workers=4 -rss_limit_mb=1024
```

### Reproducing & Minimizing a Crash Artifact

```bash
cargo +nightly fuzz run --fuzz-dir fuzz <target> fuzz/artifacts/<target>/crash-<hash>
cargo +nightly fuzz tmin --fuzz-dir fuzz <target> fuzz/artifacts/<target>/crash-<hash>
```

### Corpus Hygiene

- Seed files committed under `fuzz/corpus/<target>/` MUST stay small (`< 1 KiB` each) and MUST NEVER contain real passwords, keys, tokens, or personal data.
- `fuzz/target/` and `fuzz/artifacts/` are gitignored; do not commit raw crash dumps or large generated corpora.
