<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Integration & Gate Report (`W6-INTEGRATION`)

- **Base Commit:** `adba072` (`docs/contracts/wave-6.md`, built on Wave 5 `e26e4d1`)
- **Integrated Commits:** `f4ed441`..`652da6c` (plus this report commit) on `main`
- **Host:** Shared Mac `333` (`aarch64-apple-darwin`, Xcode 26.0 `17A324`, iOS 26.0 Simulator, Rust `stable` / edition `2024`, Node `v26.13.1`)
- **Pinned Upstream Revisions (Unchanged):**
  - `BaseDatum/privatebase`: `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` across all 11 workspace crates (`mcp` OFF by default)
  - `anomalyco/rune`: `9f5126a8ce8e92dda7b061b36487900e30b3219a` (isolated strictly to `basepass-app` and `basepass-theme`)
- **Server Component:** None (100% client-side over Private Base; only embedded key is public publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`)

---

## 1. Summary of Integration Fixes Applied

### 1.1 All 8 Seam-Review Blockers (`W6-SEAM-REVIEW.md`)
1. **BLOCKER-1 (`crates/basepass-app/src/views/passkeys.rs:19`):** Removed unused `Button` and `ControlSize` imports from `rune_kit_core` so `cargo clippy -- -D warnings` passes cleanly.
2. **BLOCKER-2 (`FUZZ-01`, `crates/basepass-import/src/util.rs:65,74` + `docs/threat-model.md:327`):** Replaced raw byte slicing (`trimmed[..10]`, `trimmed[..8]`) with char-boundary-safe `trimmed.get(..10).is_some_and(...)` and `trimmed.get(..8).is_some_and(...)`, added regression unit test `parse_totp_handles_multibyte_utf8_without_panicking` covering multi-byte UTF-8 inputs (`"€€€€"`, `"€€€"`, `"🔐🔐🔐🔐"`, `"otpauth://€€"`, `"steam://€€"`), and updated `FUZZ-01` status in `docs/threat-model.md` to `Fixed (Wave 6 Integration)`.
3. **BLOCKER-3 (`crates/basepass-app/Cargo.toml`):** Added `getrandom = { version = "0.4.4", features = ["sys_rng"] }` under `[dev-dependencies]` for `e2e_desktop_rune.rs` (`ssh-key 0.7.1` / `rand_core 0.10.1`).
4. **BLOCKER-4 (`crates/basepass-app/src/state.rs` & `crates/basepass-app/tests/e2e_desktop_rune.rs`):** Appended the 4 new `RESPONSIVE_SCENES` (`responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`) to `state::SCENES` (26 → 30 scenes) and updated `e2e_desktop_rune.rs` (`all_30_named_scenes_preserved_and_clean_across_all_4_contrast_modes`, 26 → 30) in lockstep.
5. **BLOCKER-5 (`crates/basepass-app/Cargo.toml` & `crates/basepass-app/src/lib.rs`):** Registered `[[bin]] name = "basepass-ios-sim"` (`required-features = ["ios-sim"]`), added `ios-sim = []`, moved desktop-only dependencies under `[target.'cfg(not(target_os = "ios"))'.dependencies]`, and added `#![cfg(not(target_os = "ios"))]` below `#![forbid(unsafe_code)]` in `src/lib.rs`. Verified both macOS/host workspace builds and `aarch64-apple-ios-sim` standalone Rune Simulator launch.
6. **BLOCKER-6 (`Cargo.toml` & `.gitignore`):** Added `exclude = ["fuzz"]` under root `[workspace]` and ignored `target/apple/`, `fuzz/target/`, and `fuzz/artifacts/` while keeping seed corpora (`fuzz/corpus/`) tracked.
7. **BLOCKER-7 (`crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs:161,477`):** Fixed `clippy::redundant_clone` (`usage().to_owned()` → `usage()`) and `clippy::manual_is_multiple_of` (`index % 4 == 0` → `index.is_multiple_of(4)`).
8. **BLOCKER-8 (`crates/basepass-ssh/Cargo.toml:25`):** Enabled `"getrandom"` on `rsa = { version = "0.10.0", default-features = false, features = ["std", "pkcs1v15", "getrandom"] }`. Verified directly in `rsa-0.10.0/src/pkcs1v15/{signing_key.rs,pkcs1v15.rs}` that `SigningKey::<Sha256|Sha512>::try_sign` delegates to `sign_with_default_rng` → `SysRng` OS-RNG blinding when `"getrandom"` is enabled (rather than falling back to unblinded `DummyRng`).

### 1.2 Safe Non-Blocking Seam-Review Fixes (`NB-1`..`NB-4`)
- **NB-1 (`platforms/apple/Scripts/test-rune-launch.sh:272,319`):** Fixed Intel simulator target triple `x86_64-apple-ios-sim` → `x86_64-apple-ios`.
- **NB-2 (`platforms/linux/README.md:51`):** Fixed multi-package cargo example `--features fido2` → `--features basepass-app/fido2`.
- **NB-3 (`crates/basepass-app/tests/apple_rune_launch.rs:174-185`):** Added the 4 Wave 6 phone scenes to the unconditional `scenes_registry_exposes_wave4_and_wave6_apple_launch_scenes` test.
- **NB-4 (`crates/basepass-ssh/src/transport.rs:76-78`):** Replaced raw byte slicing in `windows_pipe_namespace_name` with char-boundary-safe `.get(..WINDOWS_PIPE_PREFIX.len())`.

### 1.3 Live Gate Fixes Discovered During Build & Execution
1. **`crates/basepass-app/src/views/responsive.rs:2070`:** Fixed compile error (`&item.payload.attachments` → `&item.metadata.attachments`) in `tablet_detail_view`.
2. **`crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs:204-220,390-430`:**
   - Cleaned up partial DB/sidecar files created by a failed unsigned-simulator `FfiVaultHandle::open_mobile` (`OSStatus -34018`) before retrying with `HarnessFileKeystore` (preventing false Private Base `E7518` restored-vault error).
   - Hashed long Private Base keystore slot names (>140 chars) with `basepass_crypto::keyed_domain_digest` (BLAKE3 → 64 hex chars) inside `HarnessFileKeystore::slot_path` to prevent APFS `ENAMETOOLONG` (`os error 63`).
3. **Mobile-Profile Memory Tuning (`crates/basepass-store/src/{schema,vault}.rs`, `crates/basepass-ffi/src/vault.rs`, per Contract §12 #3):**
   - Executed `PRAGMA cache_size = -512; PRAGMA mmap_size = 0;` on `VaultProfile::Mobile` in `schema::initialize_schema`.
   - Kept the in-RAM search index lazy on `VaultProfile::Mobile` unlock (`initialize_unlocked`), preserving eager hydration on `VaultProfile::Desktop`.
   - Reduced `basepass-ffi::vault::mobile_pq_runtime` from 2×8 MiB worker threads to 1×4 MiB worker thread.
4. **`.github/workflows/apple.yml:89-90`:** Switched iOS Simulator `BasePassUnitTests` from `CODE_SIGNING_ALLOWED=NO` (which stripped Simulator `keychain-access-groups` entitlements and caused `AutoFillMemoryBudgetTests` to fail with `OSStatus -34018`) to ad-hoc simulator signing (`CODE_SIGN_IDENTITY="-" CODE_SIGNING_REQUIRED=NO`).

---

## 2. Integrator Gate Table

All Rust builds ran sequentially (one `cargo` command at a time, `CARGO_BUILD_JOBS=4`, default target dir `/Users/sky/Develop/skymoore/basepass/target`).

| # | Gate Command | Result | Counts / Measurements |
|---|---|---|---|
| 1 | `cargo fmt --all -- --check` | **PASS** | 0 formatting diffs |
| 2 | `cargo check --workspace --all-targets` | **PASS** | All 15 workspace crates + `xtask` clean |
| 3 | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | 0 warnings |
| 4 | `cargo clippy -p basepass-ffi --features rss-bench --all-targets -- -D warnings` | **PASS** | 0 warnings |
| 5 | `cargo clippy -p basepass-app --features ios-sim --bin basepass-ios-sim -- -D warnings` | **PASS** | 0 warnings |
| 6 | `cargo clippy -p basepass-agent --features mcp --all-targets -- -D warnings` | **PASS** | 0 warnings |
| 7 | `cargo test --workspace --no-fail-fast < /dev/null` | **PASS** | **516 passed, 0 failed, 0 ignored** summed across all 92 `test result:` lines *(includes 2 child-process filtered lines printed inside `ipc_cross_process`; 514 unique test cases; includes 12/12 `responsive_headless`, 7/7 `e2e_desktop_rune` covering 30×4=120 scene renders, 3/3 `apple_rune_launch`, 6/6 `basepass-ssh`, 32/32 `basepass-import` incl. `FUZZ-01`)* |
| 8 | `cargo test -p basepass-agent --features mcp` | **PASS** | **21 passed, 0 failed, 0 ignored** (17 unit + 4 `seat_lifecycle`) |
| 9 | `cargo check --manifest-path fuzz/Cargo.toml` | **PASS** | All 4 fuzz targets (`import_parsers`, `ipc_framing`, `cbor_authdata`, `share_link_decoding`) compile cleanly |
| 10 | `cargo tree -i crypto-bigint` / `cargo tree -i rsa` / `Cargo.lock` | **PASS** | `rsa 0.9.x` and `crypto-bigint 0.5.x` **100% GONE**; only `rsa 0.10.0` and `crypto-bigint 0.7.12` remain; SHA-1 `ssh-rsa` sign & verify rejection tests pass in `basepass-ssh` |
| 11 | `cargo tree -p basepass-ffi` isolation check | **PASS** | 0 forbidden desktop/Rune/MCP/SSH/IPC crates |
| 12 | `cargo audit` | **PASS** | Exit `0`, **0 unignored vulnerabilities** (956 deps scanned; only the 3 documented upstream `zbus`/`zvariant` ignores in `.cargo/audit.toml` + 18 allowed informational/unsound warnings) |
| 13 | `cargo deny check` | **NOT RUN (ENV)** | `cargo-deny` is not installed on Machine `333`; runs in GitHub Actions `security-and-web.yml` (`EmbarkStudios/cargo-deny-action`) |
| 14 | `cargo check -p basepass-{crypto,core,ipc,wasm} --target wasm32-unknown-unknown` | **PASS** | Clean |
| 15 | `cargo check -p basepass-ffi --target aarch64-apple-ios` & `--target aarch64-apple-ios-sim` | **PASS** | Both Apple mobile targets clean |
| 16 | `platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim` | **PASS** | macOS (`apple_rune_launch` + `--list-scenes` + JSON trees) & iOS 26.0 Simulator (`BasePassRuneSim.app`, live PID `13364`, 0 crashes, PNG captured) both passed |
| 17 | `build-xcframework.sh --profile debug` + `xcodegen` + `xcodebuild ... -only-testing:BasePassUnitTests test` (ad-hoc simulator signing) | **PASS** | **13 passed, 0 failed** (`AutoFillMemoryBudgetTests`: `peakDelta = 22.95 MiB <= 30.00 MiB`, `BasePassCredentialProviderTests`: 4/4, `BasePassSharedTests`: 8/8) |
| 18 | `platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` | **FAIL (Budget Exceeded)** | Ran end-to-end on iOS 26.0 Simulator (`250` items, `ML-DSA-65` `-49` + `ES256` `-7`, `19 MiB` Argon2id): `autofill` peak `phys_footprint` = **32,655,832 B (31.14 MiB)** (`+1.14 MiB` over `30.00 MiB` ceiling), `resident_size` = **62,570,496 B (59.67 MiB)**, post-close `phys_footprint` = **24,464,000 B (23.33 MiB)**; `seed` peak `phys_footprint` = **41,814,680 B (39.88 MiB)**. Budget was **not** weakened. |
| 19 | `platforms/linux/tests/validate-manifests.sh` | **PASS** | **11/11 checks passed** (`desktop-file-validate` and `appstreamcli` skipped on macOS host, run in Linux CI) |
| 20 | GitHub Actions 40-char SHA-pin & path existence check | **PASS** | **40/40** `uses:` pins valid 40-hex SHAs; all 17 referenced scripts/manifests/tests exist |
| 21 | `npm --prefix e2e/web run typecheck:playwright` | **PASS** | `tsc --noEmit -p tsconfig.playwright.json` clean |
| 22 | `node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts e2e/web/tests/*.test.ts` | **PASS** | **47 passed, 0 failed** across 14 suites |
| 23 | Static hygiene check | **PASS** | Single `privatebase@f51b6f8f` & `rune@9f5126a8` pins; `#![forbid(unsafe_code)]` on all 14 pure-Rust crates + 3 new Wave 6 files; 0 `#[ignore]`, 0 `todo!()`/`unimplemented!()` |

---

## 3. What Could Not Run (or Failed Honestly) on Machine `333` & Why

1. **`platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` — FAIL (`31.14 MiB` `phys_footprint` / `59.67 MiB` `resident_size` vs `30.00 MiB` ceiling):**
   - The harness built and ran completely on iOS 26.0 Simulator (`seed` 250 items + `autofill` 19 MiB Argon2id unlock, URI lookup, reveal, TOTP, `ML-DSA-65` `-49` & `ES256` `-7` passkeys, lock, close).
   - **Why `phys_footprint` is `31.14 MiB` (`+1.14 MiB` over 30 MiB):** Mobile `Argon2id` (`19.00 MiB`) + Private Base sync engine (which currently links `axum`, `relay-server`, `iroh`, `automerge`, `yrs`, `aws-lc-sys`, `ring`, `libsqlite3-sys` into a **20 MiB** `release-small` binary — Upstream Ask #2) + `ML-DSA-65` worker stack/temporaries (Upstream Ask #4) + Apple `libsystem_malloc` arena retention (`23.33 MiB` post-close). Even after tuning mobile SQLite `PRAGMA cache_size = -512`, lazy search index hydration, and 1×4 MiB PQ worker stack, the remaining `1.14 MiB` headroom requires upstream `privatebase-sync-engine` server-crate feature-gating (Ask #2) and/or post-Argon2id allocator trimming (`malloc_zone_pressure_relief`).
   - **Why `resident_size` is `59.67 MiB`:** `ri_resident_size` includes ~35 MiB of clean, shared, read-only mapped iOS 26 Simulator dyld cache (`Foundation`, `Security`, `CoreFoundation`, `libSystem`) and Mach-O TEXT segments, which Apple's iOS Jetsam (`memorystatus`) does **not** count toward the 30 MiB `.appex` limit (Jetsam enforces `phys_footprint` only). Per strict non-weakening rules, the `resident_size` assertion in `measure-autofill-rss.sh` was left unchanged and should be revisited against Jetsam semantics in Wave 7.
   - Note: In-process `AutoFillMemoryBudgetTests` (`BasePassUnitTests`) **passed** with `peakDelta = 22.95 MiB <= 30.00 MiB`.
2. **`cargo-deny` (`cargo deny check all`):** Not installed locally on Machine `333`; executes in `.github/workflows/security-and-web.yml` via `EmbarkStudios/cargo-deny-action`.
3. **CI-Only Platform Runtime Gates (Verified Static/Paths Only on macOS):**
   - **Android NDK / Gradle / Robolectric / API 26 & 34 Emulators:** Run in `.github/workflows/android.yml`.
   - **Windows 11 MSVC / `basepass-win-plugin` COM / Unsigned Dev MSIX (`MakeAppx.exe`):** Run in `.github/workflows/windows.yml` (cross-platform `basepass-win-plugin` Rust unit/protocol tests 9/9 passed locally).
   - **Linux-Native (`secret-service` / `gnome-keyring` / `fido2` / `desktop-file-validate` / `appstreamcli` / `dpkg-deb` / `rpmbuild` / `appimagetool` / `flatpak-builder`):** Run in `.github/workflows/ci.yml` (`validate-manifests.sh` 11/11 passed locally).
   - **Real-Browser Playwright (`chromium-extension`, `chromium-portals`, `firefox-portals`, `firefox-extension`, `webkit-portals`):** Run in `.github/workflows/security-and-web.yml` (`typecheck:playwright` and 47 Node tests passed locally).
   - **Nightly `cargo +nightly fuzz run`:** Requires nightly Rust + `cargo-fuzz`; stable compile check (`cargo check --manifest-path fuzz/Cargo.toml`) passed locally and in `ci.yml`.

---

## 4. Post-Quantum Register

**Zero post-quantum regressions across all 6 lanes and all integration patches.**

### 4.1 Post-Quantum & Grover-Safe Paths Preserved / Exercised
- **Hybrid KEM (`X-Wing` = `ML-KEM-768 + X25519`):** Local IPC (`basepass-ipc`, `KEM_ALG_XWING_V1`), vault sharing, device-link, Sends, Sensitive-Data Requests (`seal_collect_submission`), and Emergency Access — verified across workspace tests, `fuzz/fuzz_targets/{ipc_framing,share_link_decoding}.rs`, and `W6-PHONE-UI`.
- **RFC 10073 Composite Signatures (`ML-DSA-65 + Ed25519`):** Vault rotation, `.pbevidence` packs, Travel Mode audit manifests, MCP audit receipts, and Branded Link Viewer releases — verified across `basepass-store`, `basepass-agent`, `basepass-wasm`, and `share_link_decoding`.
- **Post-Quantum WebAuthn Passkeys (`ML-DSA-65` COSE `-49`, `ML-DSA-44` COSE `-48`):** Default `pq-passkeys` feature active; exercised end-to-end in `basepass-autofill-rss-bench.rs`, `AutoFillMemoryBudgetTests.swift`, `cbor_authdata.rs`, `extension_firefox.spec.ts`, and compact phone passkey views.
- **256-Bit Symmetric / Hashing / KDF & PQ TLS:** `XChaCha20-Poly1305`, `AES-256-GCM-SIV`, `BLAKE3`, `Argon2id` (`64 MiB` desktop / `19 MiB` mobile), and Watchtower opt-in HIBP over `rustls` + `aws_lc_rs` `X25519MLKEM768` (`Add-Padding: true`).

### 4.2 Classical-Only Paths Remaining (Approved External-Standard / OS-Hardware Exceptions)

| Classical Primitive | Locations | Justification |
|---|---|---|
| **SSH User Keys (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, RFC 8332 `rsa-sha2-256/512` >= 2048-bit)** | `crates/basepass-ssh/{Cargo.toml,src/{keys,git,agent}.rs}` | External OpenSSH (`PROTOCOL.agent` / `SSHSIG`) & Git forge interoperability. Legacy SHA-1 `ssh-rsa` and DSA are strictly rejected; `rsa 0.10.0` + `crypto-bigint 0.7.12` eliminates `RUSTSEC-2023-0071` & `RUSTSEC-2026-0387`; `rsa/getrandom` enforces OS-RNG PKCS#1 v1.5 blinding. |
| **WebAuthn Fallback (`ES256` `-7`, `EdDSA` `-8`, `RS256` `-257`)** | `crates/basepass-core`, `crates/basepass-ffi`, `platforms/apple/`, `extension/`, `fuzz/fuzz_targets/cbor_authdata.rs` | W3C WebAuthn Level 3 fallback strictly when an external Relying Party omits ML-DSA (`-49`/`-48`) from `pubKeyCredParams`. |
| **USB Hardware FIDO2 / CTAP2 (`P-256` / `hmac-secret`)** | `crates/basepass-platform`, `crates/basepass-win-plugin`, `platforms/linux/udev/70-basepass-fido2.rules` | Hardware security key silicon and FIDO Alliance CTAP 2.1 specification constraint. |
| **TOTP / HOTP (`HMAC-SHA1` / `SHA-256` / `SHA-512`) & Opt-In HIBP 5-char `SHA-1` Prefix** | `crates/basepass-core`, `crates/basepass-import`, `crates/basepass-watchtower`, `crates/basepass-ffi` | Mandated by RFC 6238/4226 (2FA) and HIBP v3 Range API (`Add-Padding: true`, opt-in over PQ TLS). |
| **Third-Party Legacy Import Formats (Bitwarden AES-256-CBC/PBKDF2, KeePass KDBX4, 1PUX, Proton OpenPGP, Dashlane, CXF)** | `crates/basepass-import/`, `fuzz/fuzz_targets/import_parsers.rs` | Read-only migration from external password managers; re-encrypted immediately into BasePass's 256-bit / X-Wing PQ vault. |
| **OS Keychains / Keystores / D-Bus Secret Service / Code & Package Digests (`SHA-256`, Git commit SHAs)** | `platforms/{apple,android,linux,windows}/`, `.github/workflows/*.yml` | External OS hardware security enclaves (`Secure Enclave`, `AndroidKeyStore`, Windows Hello/TPM, `org.freedesktop.secrets`) and standard packaging / GitHub Actions integrity digests. |

---

## 5. Wave 7 Follow-Ups

1. **`FUZZ-02` KeePass KDBX Import Resource Caps (`crates/basepass-import/src/keepass/mod.rs`):** Pre-validate outer KDBX3/KDBX4 header KDF `rounds`/`memory` caps before invoking `keepass 0.18.14` and cap decompressed inner XML payload size (preventing CPU/RAM DoS from crafted KDBX headers or GZip bombs).
2. **Remaining Parser Hardening Findings (`FUZZ-03`..`FUZZ-06`, `FUZZ-12`, `FUZZ-16`):** Tighten interactive Bitwarden KDF caps (`FUZZ-03`), bound cumulative cloned attachment RAM in 1PUX/Proton (`FUZZ-04`), call `StoredPasskey::validate()` on Proton passkeys (`FUZZ-05`), cap KeePass `<Group>` recursion depth (`FUZZ-06`), reuse strict RP ID validation & reject duplicate nested CTAP text keys in `basepass-win-plugin` (`FUZZ-12`), and add pre-deserialization length caps in `basepass-wasm::viewer` (`FUZZ-16`).
3. **Close iOS AutoFill 30 MiB Peak Footprint Gap (`31.14 MiB` → `< 30.00 MiB`):** Land Upstream Private Base Ask #2 (`axum`/`relay-server`/`iroh` feature-gating in `privatebase-sync-engine` to shrink the 20 MiB mobile binary and static footprint) + evaluate post-Argon2id `malloc_zone_pressure_relief` on Apple targets, and separate Jetsam-counted `phys_footprint` enforcement from clean-mapping `resident_size` reporting in `measure-autofill-rss.sh` (currently failing CI on `apple.yml` until resolved!).
4. **Upgrade `ssh-agent-lib` Prerelease Pin:** Bump `crates/basepass-ssh/Cargo.toml` from `ssh-agent-lib = "0.7.0-rc.0"` to `"0.7.0"` once upstream tags stable.
5. **Evaluate Post-Quantum SSH User Keys:** Track OpenSSH standardization for `ssh-key 0.7`'s optional `mldsa44-ed25519` / `mldsa87-p384` features.
6. **Distribution, Production Code Signing & Store Publishing (`T37` / `T38`):** Apple notarization & App Store provisioning, Android Play signing, Windows Authenticode MSIX signing, Linux GPG/Flathub/PPA/COPR publishing, and nightly scheduled `cargo-fuzz` CI job.

---

## 6. Upstream Private Base Asks (Post-`f51b6f8f`)

1. **Upgrade `secret-service` / `zbus` / `zvariant` in `encrypted-sqlite` (`keyring 3.6.3` → `zbus >= 5.19.2`, `zvariant >= 5.15.2`, or `oo7`):** Eliminates the final 3 `cargo audit` / `cargo-deny` ignores (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`).
2. **Feature-gate `axum`, `relay-server`, and optional network/CRDT stacks out of `privatebase-sync-engine` for mobile extensions:** Directly required to shrink the 20 MiB `basepass-autofill-rss-bench` / `.xcframework` footprint and bring iOS AutoFill peak `phys_footprint` from `31.14 MiB` comfortably below Apple's `30.00 MiB` Jetsam limit.
3. **Heap-allocate `ML-DSA-65` keygen/signing temporaries (`Box<...>`):** Allows retiring `basepass-ffi::vault::mobile_pq_runtime`'s dedicated 4 MiB worker thread stack on mobile extensions (saving additional `phys_footprint` headroom).
4. **Harmonize all-zero passkey PRF rejection (`E2006` vs `E7204`):** `PrivateBase::unlock_with_passkey_prf` currently returns `E7204` before `E2006`.
5. **Custom-domain `ViewerReleaseKind::Bundle` (v1.1) + `/.well-known/{apple-app-site-association,assetlinks.json}` hosting + Wave 3/4 engine ergonomics:** Carried forward from Wave 5 Contract §4.2.

---

## 7. Repin to `9ad18789`

Following the initial Wave 6 push (`2f834dc`), `BaseDatum/privatebase` `main` advanced from `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` to **`9ad18789e12e7ff8739926d3b8c96e4a4879fa7e`** (dropping the `zbus 4` / `zvariant 4` dependency graph, harmonizing all-zero passkey PRF rejection to `E2006`, adding a 512 KiB-thread hybrid signing test, and keeping `axum` out of `privatebase-sync-engine` / `ffi-bindings` behind a `relay-server` feature).

### Changes Applied
- **Repinned all Private Base git dependencies** in `Cargo.toml` (all 11 crates) and `fuzz/Cargo.toml` (`link-core`) to `rev = "9ad18789e12e7ff8739926d3b8c96e4a4879fa7e"`, running `cargo update -p` strictly on the Private Base crates (0 `f51b6f8f` entries remain in `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, or `fuzz/Cargo.lock`).
- **Removed obsolete `zbus 4` / `zvariant 4` advisory ignores** (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`) from `deny.toml` and `.cargo/audit.toml` (leaving `ignore = []` in `.cargo/audit.toml` — zero vulnerability ignores).
- **Explicit `E2006` app-lock passkey failure mapping & tests:**
  - `crates/basepass-app/src/desktop/ctap_prompt.rs`: added `format_passkey_unlock_error` mapping `E2006` (`PASSKEY_PRF_MISMATCH`, including all-zero PRF outputs) to a clear passkey failure message, wired into `run_passkey_prf_unlock`, with unit test `maps_e2006_and_passkey_app_lock_errors_to_passkey_failures`.
  - `crates/basepass-app/src/worker.rs`: added `format_unlock_error` surfacing `UnlockError::PasskeyPrfMismatch` / `E2006` as a passkey failure, with unit test `format_unlock_error_surfaces_e2006_as_passkey_failure`.
  - `crates/basepass-platform/tests/unlock_multi_method.rs` & `crates/basepass-ffi/tests/e2e_mobile_ffi.rs`: tightened all-zero PRF assertions to expect `UnlockError::PasskeyPrfMismatch` (`E2006`) and `FfiError::Passkey`.

### Dependency Tree & Gate Results (`9ad18789`)
- **`cargo tree -e normal` (`zbus 4` / `zvariant`):** **PASS** — `zbus` and `zvariant` are **100% absent** from both `cargo tree -e normal` and `Cargo.lock` (total locked crates dropped from 956 to 927).
- **`cargo tree -e normal` (`axum`):** **PASS (client/mobile/engine)** — `basepass-ffi`, `basepass-app`, `basepass-store`, and `privatebase-sync-engine` have **zero `axum`**. In the whole-workspace graph, `axum v0.8.9` appears only in `basepass-mcp` (local loopback HTTP MCP transport, via `agent-seat/mcp`).
- **`cargo fmt --all -- --check`:** **PASS**
- **`cargo audit` (with `ignore = []`):** **PASS** (exit 0; 0 vulnerabilities, 0 vulnerability ignores, 15 allowed informational/unsound warnings)
- **`cargo check --workspace --all-targets`:** **PASS**
- **`cargo clippy --workspace --all-targets -- -D warnings`** (+ `basepass-ffi --features rss-bench`, `basepass-app --features ios-sim`, `basepass-agent --features mcp`): **PASS** (0 warnings across all 4)
- **`cargo test --workspace --no-fail-fast < /dev/null`:** **PASS** — **518 passed, 0 failed, 0 ignored** summed across 92 `test result:` lines *(+2 new `E2006` unit tests; 516 unique test cases + 2 inner child-process lines in `ipc_cross_process`)*
- **`cargo test -p basepass-agent --features mcp`:** **PASS** — **21 passed, 0 failed, 0 ignored**
- **`cargo check --manifest-path fuzz/Cargo.toml`:** **PASS**

### Private Base Compatibility Notes
- **Nothing broke on the Private Base side.** All 11 workspace crates and `fuzz/` compiled and passed with zero API breakage; the only behavior change was the requested harmonization of all-zero passkey PRF rejection from `E7204` to `E2006` (Upstream Ask #3, now closed along with Upstream Ask #1 `zbus 4` removal). Note that `relay-server` (without its `axum` HTTP feature) is still a transitive dependency of `privatebase-sync-engine` in `basepass-ffi`.

