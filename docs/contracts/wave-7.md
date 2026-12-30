<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 7 Frozen Contract

> **Status:** FROZEN
> **Base Commit:** `8c88d7f4fb0d4464184190f3da064dfb4a32d8bc` (`main` after Wave 6 integration + `privatebase` repin)
> **Upstream Private Base Pin:** `https://github.com/BaseDatum/privatebase.git` @ `9ad18789e12e7ff8739926d3b8c96e4a4879fa7e`
> **Upstream Rune Pin:** `https://github.com/anomalyco/rune.git` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
> **Board Tasks Covered:** CI green-up across all 5 workflows (`W7-CI-FIX`), **T25** Apple AutoFill `<= 30.00 MiB` `phys_footprint` + remaining Apple dev-build work (`W7-APPLE-MEM`), **T26** Android Gradle host / `AutofillService` / `CredentialProviderService` CI-ready completion (`W7-ANDROID`), **T27** Windows 11 passkey plugin + `FUZZ-12` + unsigned dev MSIX (`W7-WINDOWS`), **FUZZ-02..06 / FUZZ-16** import & WASM resource-cap hardening (`W7-IMPORT-HARDENING`), and **T34 / T35 / T36** desktop, mobile, and browser/portal E2E gap closure (`W7-E2E`).
> **Explicitly Out of Scope:** Distribution, production code signing, Apple notarization, TestFlight / App Store / Play Store / Microsoft Store / Firefox AMO / Chrome Web Store submission (**T37**, **T38**). Wave 7 delivers a built, tested, hardened application across all target platforms.

---

## 1. How Wave 7 Works (Swarm Rules)

Wave 7 executes as **6 parallel no-compile writer lanes** followed by **1 Integrator**.

1. **Writers do NOT compile or execute builds/tests.** Every writer lane reads the contract and codebase, edits only its owned files, performs thorough static self-review, and writes its lane report (`lane-reports/W7-<LANE>.md`). Writers **MUST NOT** run `cargo`, `rustc`, `gradle`, `./gradlew`, `xcodebuild`, `xcodegen`, `npm`, `bun`, `playwright`, `pwsh`, or any test runner, and **MUST NOT** make mutating `git` changes (`git commit`, `git add`, `git checkout`, `git reset`, `git stash`, `git push`). Read-only inspection (`git status`, `git diff`, reading files) is permitted.
2. **Strict disjoint file ownership (§5).** Two writer lanes NEVER touch the same file. The **Integrator** exclusively owns root `Cargo.toml`, root `Cargo.lock`, `.gitignore`, generated `platforms/apple/BasePass.xcodeproj/project.pbxproj`, and `lane-reports/W7-INTEGRATION.md` / `lane-reports/W7-SEAM-REVIEW.md`.
3. **Never touch `xtask/` or `assets/`.** Brand-asset automation is outside Wave 7 scope.
4. **Zero-server client architecture.** BasePass ships **NO backend crate, NO custom relay, NO hosted API, and NO server deployment**. Send and Request web pages are served by Private Base's Branded Link Viewer (`pb.share_link(...)` / `basepass-wasm`). All sync, auth, sharing, and agent seats come from `BaseDatum/privatebase`. `basepass-mcp` is strictly a local process (`stdio`, optionally loopback HTTP only).
5. **Mandatory Rune skill for Rune lanes.** `W7-APPLE-MEM`, `W7-E2E`, and `Integrator` **MUST** read `.agents/skills/rune/SKILL.md` before modifying any Rune host, iOS simulator harness, or desktop Rune E2E test.
6. **Mandatory lane reports (§10).** Every writer lane writes `lane-reports/W7-<LANE>.md` including the mandatory **Post-Quantum Audit** section (post-quantum wherever possible; list every item still classical and why).
7. **Machine `333` discipline (Integrator only).** One `cargo` build at a time; always pass `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`; never run whole-workspace `--release` builds on Machine `333`; never wait on `/tmp/theuth-build.lock`; never kill processes you did not start; never touch `/Users/sky`'s parent dotfiles `.git`.

---

## 2. Global Invariants & Wave 6 Carry-Forwards

Every lane in Wave 7 MUST preserve all prior-wave invariants:

- **Rust toolchain & lints:** `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"`, pinned toolchain `stable` (`rust-toolchain.toml` with `rustfmt`, `clippy`, and targets `aarch64-apple-ios`, `aarch64-linux-android`, `wasm32-unknown-unknown`).
- **`#![forbid(unsafe_code)]`** stays enabled on all 14 pure-Rust crates (`basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-ipc`, `basepass-theme`, `basepass-agent`, `basepass-mcp`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`, `basepass-import`, `basepass-watchtower`, `basepass-ssh`). Only OS/FFI boundary crates (`basepass-platform`, `basepass-ffi`, `basepass-win-plugin`) use `#![deny(unsafe_code)]` with narrow `#[allow(unsafe_code)]` blocks and explicit `// SAFETY:` comments (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`).
- **Rune isolation:** `rune` dependencies remain strictly confined to `basepass-app` (and future Rune adapters in `basepass-theme`). All non-GUI crates remain 100% Rune-free.
- **No custom cryptography:** Always wrap audited crates (`chacha20poly1305`, `blake3`, `argon2`, `aes`, `cbc`, `chacha20`, `twofish`, `hmac`, `sha2`, `pbkdf2`, `zeroize`, `passkey-authenticator`, `passkey-crypto`) and Private Base's `sealed-envelope` / `device-keys` / `privatebase`. Never hand-roll ciphers, KDFs, MACs, or COSE/CBOR/WebAuthn signature encoders.
- **No silent stubs or weakened tests:** Zero `todo!()`, zero `#[ignore]` additions to hide failures, zero weakened security assertions.
- **Bitwarden import preserved:** Bitwarden JSON (personal & org), password-protected encrypted JSON, account-restricted detection, CSV, and ZIP importers MUST remain 100% intact and pass all existing + new resource-cap tests.
- **Secret hygiene:** Never print tokens, passwords, master keys, private keys, TOTP secrets, PRF seeds, or raw decrypted payloads in logs, error strings, `Debug` output, CI workflow logs, or accessibility values.
- **Brand palette:** Canonical Faience tokens only (`#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`). Zero Carnelian accents.
- **SPDX headers:** Every new or edited source/script/workflow/markdown file begins with:
  - Rust/Swift/Kotlin/TS/JS: `// SPDX-FileCopyrightText: 2026 BaseDatum` / `// SPDX-License-Identifier: Apache-2.0 OR MIT`
  - Shell/YAML/TOML/Properties/PowerShell: `# SPDX-FileCopyrightText: 2026 BaseDatum` / `# SPDX-License-Identifier: Apache-2.0 OR MIT`
  - XML/HTML/Markdown: `<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->` / `<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->`

### 2.1 Wave 6 Carry-Forwards & Binding Rulings

1. **CI Failures Observed on `8c88d7f` (All 5 Workflows):**
   - Every workflow job invoking `cargo` died fetching the private git dependency `https://github.com/BaseDatum/privatebase.git` (`could not read Username for 'https://github.com'`, `revision 9ad18789… not found`).
   - `.github/workflows/android.yml` failed with `Android NDK not found under ANDROID_HOME` because `ubuntu-24.04` does not guarantee a preinstalled NDK in `$ANDROID_HOME/ndk`.
   - `.github/workflows/security-and-web.yml` `cargo-deny` job failed inside `EmbarkStudios/cargo-deny-action`'s Docker container with `override toolchain 'stable-x86_64-unknown-linux-musl' is not installed` (container musl rustup colliding with workspace `rust-toolchain.toml`).
   - **Binding fix (`W7-CI-FIX`):** Create one reusable local composite action `.github/actions/setup-privatebase-git/action.yml` using repository secret `PRIVATEBASE_GIT_TOKEN` (read-only token), wire it into every workflow job before `Swatinem/rust-cache` and before any `cargo` step, install a pinned Android NDK (`r27c` via `nttld/setup-ndk@ed92fe6cadad69be94a966a7ee3271275e62f779`), and replace `EmbarkStudios/cargo-deny-action` with runner-native `cargo-deny@0.22.3` via `taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd`.
2. **Apple AutoFill Memory Budget Ruling (`W7-APPLE-MEM`):**
   - Before the `privatebase@9ad18789` repin (which dropped `axum` from `basepass-ffi` and `privatebase-sync-engine`), Wave 6 measured `autofill` peak `phys_footprint = 31.14 MiB` (`32,655,832` B), post-close `23.33 MiB`, and `resident_size = 59.67 MiB` (`62,570,496` B).
   - Wave 7 target: **`lifetime_max_phys_footprint_bytes <= 30.00 MiB` (`31_457_280` B)** in `platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small`.
   - **`resident_size` non-weakening rule:** `W7-APPLE-MEM` **MUST NOT** silently weaken the `resident_size` assertion. It MAY replace the pass/fail gate on `resident_size_bytes` **ONLY** with the documented Jetsam-accurate gate on `lifetime_max_phys_footprint_bytes <= 31_457_280` (because Apple's iOS `memorystatus` / Jetsam daemon enforces `phys_footprint`—dirty + compressed anonymous memory—and explicitly excludes clean read-only shared dyld cache pages counted in `resident_size`), while **continuing to measure and record `resident_size_bytes`** in `target/apple/autofill-rss-report.json` and the summary table, AND **explicitly documenting the change** in both `platforms/apple/Scripts/measure-autofill-rss.sh` and `lane-reports/W7-APPLE-MEM.md`.
3. **Dependency Version Ruling (`ssh-agent-lib`):**
   - Verified directly against `https://index.crates.io/ss/h-/ssh-agent-lib` on 2026-12-30: the latest published version is **`0.7.0-rc.0`** (`pubtime = 2026-12-21T10:33:43Z`, not yanked). **`0.7.0` final does NOT exist yet.**
   - Therefore Wave 7 **retains** `ssh-agent-lib = "0.7.0-rc.0"` in `crates/basepass-ssh/Cargo.toml` (no speculative bump; re-check in a future wave once upstream publishes `0.7.0` final).

---

## 3. Post-Quantum Mandate (Binding on Every Lane)

BasePass is **post-quantum wherever possible**:

| Boundary | Post-Quantum Algorithm | Status |
| :--- | :--- | :--- |
| Vault sync, envelopes, device keys, recovery kits, sharing, Sends & Requests | Private Base `privatebase@9ad18789` (`ML-KEM-768` / `X-Wing` + `ML-DSA-65` + `XChaCha20-Poly1305` / `AES-256-GCM` + `BLAKE3` + `Argon2id`) | Mandatory (active) |
| Local IPC (`basepass-ipc`: browser extension, CLI, native host, Windows 11 passkey plugin) | `X-Wing` (`X25519 + ML-KEM-768`) + `XChaCha20-Poly1305` + `BLAKE3` | Mandatory (active) |
| Website Passkeys (`basepass-core`, `basepass-ffi`, `basepass-win-plugin`, Apple/Android/Web) | Prefer FIPS 204 **`ML-DSA-65` (`-49`)** and **`ML-DSA-44` (`-48`)** whenever advertised in `pubKeyCredParams` | Mandatory (active) |
| Symmetric item/attachment encryption | `XChaCha20-Poly1305` (256-bit key, 128-bit Grover post-quantum security) + `BLAKE3` | Mandatory (active) |

**Documented Classical-Only Exceptions (must be cited in lane reports when touched):**
- **Legacy WebAuthn Relying Parties:** Classical `ES256` (`-7`) / `Ed25519` (`-8`/`-19`) only when the Relying Party does not list `-49` or `-48` in `pubKeyCredParams`.
- **Legacy Vault Imports (`basepass-import`):** Third-party export formats (Bitwarden `AES-256-CBC + HMAC-SHA256`, KeePass KDB/KDBX `AES-256-CBC` / `ChaCha20` / `Twofish` + `Argon2d`/`Argon2id`/`AES-KDF`, 1Password `1PUX`, Proton Pass OpenPGP/JSON, Dashlane, FIDO CXF) are classical because external password managers define those wire formats. Once imported into BasePass, every item is immediately re-sealed with post-quantum Private Base + `XChaCha20-Poly1305`.
- **OpenSSH Agent & Git `SSHSIG` (`basepass-ssh`):** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and `rsa-sha2-256/512` (SHA-1 `ssh-rsa` remains hard-rejected) because OpenSSH `SSHSIG` / `ssh-agent-lib 0.7.0-rc.0` does not yet standardize PQ user-key signature formats.
- **OS Passkey Plugin & Platform Signing (`basepass-win-plugin`, Android Credential Manager, Apple `ASAuthorization`):** Microsoft `webauthn.dll` plugin operation-signing keys and Android APK signing hashes use classical ECDSA/RSA/SHA-256 as mandated by OS platform APIs; the inner desktop bridge uses PQ `X-Wing` (`basepass-ipc`).
- **TOTP / HOTP (RFC 6238 / 4226):** HMAC-SHA1/SHA256/SHA512 symmetric MACs (quantum-resistant at 128-bit+ key sizes for SHA-256/512; SHA-1 retained strictly for legacy RFC 6238 compatibility).

---

## 4. Private Base Pin (`9ad18789`) & Upstream Asks

BasePass pins `https://github.com/BaseDatum/privatebase.git` at **`9ad18789e12e7ff8739926d3b8c96e4a4879fa7e`** in root `[workspace.dependencies]`. Never mix multiple revisions.

**Upstream Asks Resolved in `9ad18789` (now active in BasePass):**
1. **Ask #1 (`zbus` 4 -> 5):** Resolved (`zbus 4` removed from workspace tree; `cargo tree -d` clean on `zbus`).
2. **Ask #2 (`axum` removal from `privatebase-sync-engine` / `basepass-ffi`):** Resolved — `basepass-ffi` no longer links `axum` or HTTP server machinery, directly reducing iOS AutoFill extension binary footprint and RAM.
3. **Ask #3 (`E2006` all-zero PRF rejection):** Resolved in `privatebase`; verified end-to-end in `W7-E2E`.
4. **Ask #4 (512 KiB hybrid `ML-DSA-65` stack verification, commit `b57f9ab7`):** Resolved — `ml-dsa 0.1.3` boxes its signing matrix and uses ~160 KiB stack in release (~260 KiB in debug), verified on a 512 KiB worker thread. `W7-APPLE-MEM` can therefore safely shrink `mobile_pq_runtime()`'s 4 MiB worker thread stack in `crates/basepass-ffi/src/vault.rs`.

**Remaining Upstream Asks (informational; not blocking Wave 7):**
- `device-keys` / `sealed-envelope` `argon2` zeroize-and-return-pages hint on Apple platforms (mitigated locally in `W7-APPLE-MEM` via `malloc_zone_pressure_relief(NULL, 0)` immediately after Argon2id unlock/configure).
- `keepass` upstream bounded GZip decompression & header KDF limits (mitigated locally in `W7-IMPORT-HARDENING` via pre-parse outer header validation + bounded outer decrypt/gunzip pre-check).

---

## 5. Strict File & `Cargo.toml` Ownership Table (Zero Overlap)

Every path below belongs to **exactly one** owner. If a lane discovers a needed change outside its owned paths, it MUST NOT edit the foreign file; instead, record it under "Cross-Lane Requests" in its lane report for the Integrator.

| Lane | Rune Lane? | Owned Files & Globs | Explicitly Forbidden |
| :--- | :---: | :--- | :--- |
| **`W7-CI-FIX`** | No | `.github/actions/setup-privatebase-git/action.yml` *(new)*<br>`.github/workflows/ci.yml`<br>`.github/workflows/android.yml`<br>`.github/workflows/apple.yml`<br>`.github/workflows/windows.yml`<br>`.github/workflows/security-and-web.yml`<br>`lane-reports/W7-CI-FIX.md` | Any Rust/Swift/Kotlin/TS code, `Cargo.toml`, `Cargo.lock`, `deny.toml` |
| **`W7-APPLE-MEM`** | **Yes** | `crates/basepass-ffi/src/vault.rs`<br>`crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`<br>`crates/basepass-store/src/schema.rs`<br>`crates/basepass-app/src/bin/basepass-ios-sim.rs`<br>`platforms/apple/project.yml`<br>`platforms/apple/Config/**`<br>`platforms/apple/Scripts/**`<br>`platforms/apple/BasePassShared/**`<br>`platforms/apple/BasePassApp/**`<br>`platforms/apple/BasePassCredentialProvider/**`<br>`platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`<br>`platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift`<br>`platforms/apple/README.md`<br>`lane-reports/W7-APPLE-MEM.md` | `platforms/apple/BasePass.xcodeproj/**` *(Integrator)*,<br>`BasePassSharedTests.swift`, `BasePassCredentialProviderTests.swift`, `BasePassMobileUITests.swift` *(W7-E2E)*,<br>`crates/basepass-ffi/tests/**` *(W7-E2E)*,<br>root `Cargo.toml` |
| **`W7-ANDROID`** | No | `platforms/android/build.gradle.kts`<br>`platforms/android/settings.gradle.kts`<br>`platforms/android/gradle.properties`<br>`platforms/android/README.md`<br>`platforms/android/scripts/**`<br>`platforms/android/app/build.gradle.kts`<br>`platforms/android/app/proguard-rules.pro`<br>`platforms/android/app/src/main/**`<br>`lane-reports/W7-ANDROID.md` | `platforms/android/app/src/test/**` *(W7-E2E)*,<br>`platforms/android/app/src/androidTest/**` *(W7-E2E)*,<br>`.github/workflows/android.yml` *(W7-CI-FIX)* |
| **`W7-WINDOWS`** | No | `crates/basepass-win-plugin/**` (`Cargo.toml`, `src/**`, `tests/**`)<br>`platforms/windows/**` (`AppxManifest.xml`, `README.md`, `scripts/build-dev-msix.ps1`)<br>`lane-reports/W7-WINDOWS.md` | `.github/workflows/windows.yml` *(W7-CI-FIX)*,<br>`docs/threat-model.md` *(W7-IMPORT-HARDENING)*,<br>`crates/basepass-core/**` |
| **`W7-IMPORT-HARDENING`** | No | `crates/basepass-import/**` (`Cargo.toml`, `src/**`, `tests/**`)<br>`crates/basepass-wasm/src/viewer.rs`<br>`crates/basepass-wasm/tests/**`<br>`fuzz/corpus/import_parsers/**`<br>`fuzz/corpus/cbor_authdata/**`<br>`fuzz/fuzz_targets/import_parsers.rs`<br>`docs/threat-model.md`<br>`lane-reports/W7-IMPORT-HARDENING.md` | `crates/basepass-win-plugin/**` *(W7-WINDOWS)*,<br>`crates/basepass-cli/**` *(W7-E2E)*,<br>root `Cargo.toml` / `Cargo.lock` |
| **`W7-E2E`** | **Yes** | `crates/basepass-app/tests/e2e_desktop_rune.rs`<br>`crates/basepass-cli/tests/e2e_desktop_cli.rs`<br>`crates/basepass-store/tests/e2e_desktop_vault.rs`<br>`crates/basepass-ssh/tests/e2e_desktop_ssh.rs` *(new)*<br>`crates/basepass-mcp/tests/e2e_desktop_mcp.rs` *(new)*<br>`crates/basepass-ffi/tests/e2e_mobile_ffi.rs`<br>`platforms/apple/Tests/BasePassUnitTests/BasePassSharedTests.swift`<br>`platforms/apple/Tests/BasePassUnitTests/BasePassCredentialProviderTests.swift`<br>`platforms/apple/Tests/BasePassUITests/BasePassMobileUITests.swift`<br>`platforms/android/app/src/test/kotlin/app/basepass/android/AutofillAndPolicyUnitTest.kt`<br>`platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt`<br>`platforms/android/app/src/androidTest/kotlin/app/basepass/android/BasePassInstrumentedE2ETest.kt`<br>`e2e/web/**`<br>`lane-reports/W7-E2E.md` | Any `src/**` product code,<br>`AutoFillMemoryBudgetTests.swift` / `BasePassRuneLaunchUITests.swift` *(W7-APPLE-MEM)*,<br>`platforms/android/app/src/main/**` *(W7-ANDROID)*,<br>any `Cargo.toml` |
| **`Integrator`** | **Yes** | Root `Cargo.toml`<br>Root `Cargo.lock`<br>`.gitignore`<br>`platforms/apple/BasePass.xcodeproj/project.pbxproj` *(regenerated via `xcodegen`)*<br>`lane-reports/W7-INTEGRATION.md`<br>`lane-reports/W7-SEAM-REVIEW.md` | `xtask/**`, `assets/**` |

**Zero-Overlap Verification:** Every crate `src/`, every `tests/` file, every `platforms/*` subtree, every `.github/*` file, and `docs/threat-model.md` appears in **at most one** row above.

---

## 6. Frozen Cross-Lane Seams & Exact Signatures

### Seam `W7-S1` — CI Private Base Auth Composite Action, Android NDK & Runner-Native `cargo-deny` (`W7-CI-FIX`)

#### 1. Reusable Composite Action: `.github/actions/setup-privatebase-git/action.yml`

Every workflow job that runs `cargo` (including `fmt`, `linux-rust-and-desktop`, `wasm32`, `fuzz-compile`, `android-build-and-robolectric`, `macos-and-ios-simulator`, `windows-msvc-and-msix`, AND `supply-chain-security` which runs `cargo deny check all`) MUST invoke this action **immediately after `actions/checkout` and BEFORE `Swatinem/rust-cache` or any `cargo` step**:

```yaml
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

name: Configure Private Base Git Auth
description: Configure read-only git authentication for https://github.com/BaseDatum/ and enable Cargo git CLI fetching without ever printing the token.
inputs:
  token:
    description: Read-only token with access to BaseDatum/privatebase (secrets.PRIVATEBASE_GIT_TOKEN).
    required: false
    default: ""
runs:
  using: composite
  steps:
    - name: Configure git insteadOf and CARGO_NET_GIT_FETCH_WITH_CLI
      shell: bash
      env:
        PRIVATEBASE_GIT_TOKEN: ${{ inputs.token }}
      run: |
        set -euo pipefail
        if [ -z "${PRIVATEBASE_GIT_TOKEN}" ]; then
          echo "::error::Missing required repository secret PRIVATEBASE_GIT_TOKEN. Configure a read-only GitHub token with contents:read access to BaseDatum/privatebase so Cargo can fetch the private git dependency." >&2
          exit 1
        fi
        # Belt-and-suspenders secret masking (never echo the token or rewritten URL).
        printf '::add-mask::%s\n' "${PRIVATEBASE_GIT_TOKEN}"
        git config --global --unset-all 'url.https://github.com/BaseDatum/.insteadOf' 2>/dev/null || true
        git config --global "url.https://x-access-token:${PRIVATEBASE_GIT_TOKEN}@github.com/BaseDatum/.insteadOf" "https://github.com/BaseDatum/"
        echo "CARGO_NET_GIT_FETCH_WITH_CLI=true" >> "${GITHUB_ENV}"
        echo "Configured read-only git authentication for https://github.com/BaseDatum/ (CARGO_NET_GIT_FETCH_WITH_CLI=true)."
```

**Mandatory requirements for `W7-CI-FIX`:**
- **Cross-platform shell safety:** `shell: bash` works identically on `ubuntu-24.04`, `macos-15`, and `windows-2025` (Git Bash ships on GitHub Windows runners, and `git config --global` writes `%USERPROFILE%\.gitconfig` which Cargo's `git` CLI reads on Windows).
- **Never print the token:** Never run `git config --list` or `set -x` after writing the `insteadOf` rule.
- **Call site pattern in every workflow job:**
  ```yaml
  - name: Configure Private Base git auth
    uses: ./.github/actions/setup-privatebase-git
    with:
      token: ${{ secrets.PRIVATEBASE_GIT_TOKEN }}
  ```
- **Jobs that MUST call it:**
  1. `.github/workflows/ci.yml`: `fmt` (if any cargo command runs; safe to include or note `cargo fmt` invokes `cargo metadata` — **YES**, `cargo fmt --all -- --check` DOES invoke `cargo metadata` and fetches git deps, so `fmt` MUST call it!), `linux-rust-and-desktop`, `wasm32`, `fuzz-compile`.
  2. `.github/workflows/android.yml`: `android-build-and-robolectric` (note: `android-emulator` only runs Gradle with prebuilt artifacts downloaded from the first job and does not run `cargo`, so it does not need it).
  3. `.github/workflows/apple.yml`: `macos-and-ios-simulator`.
  4. `.github/workflows/windows.yml`: `windows-msvc-and-msix`.
  5. `.github/workflows/security-and-web.yml`: `supply-chain-security` (because `cargo deny check all` runs `cargo metadata` which fetches `BaseDatum/privatebase.git`!). (`web-extension-and-e2e` and `workflow-sha-pin-guard` do not invoke `cargo`.)

#### 2. Android NDK Pinning in `.github/workflows/android.yml`

In `android-build-and-robolectric`, install a pinned Android NDK LTS (`r27c`, NDK `27.2.12479018`) **before** `Build libbasepass_ffi.so (arm64-v8a + x86_64)` using `nttld/setup-ndk` pinned by its verified 40-char SHA:

```yaml
- name: Setup Android NDK (r27c)
  id: setup-ndk
  uses: nttld/setup-ndk@ed92fe6cadad69be94a966a7ee3271275e62f779 # v1.6.0
  with:
    ndk-version: r27c
    add-to-path: "true"
    link-to-sdk: "true"
```

Pass `ANDROID_NDK_HOME: ${{ steps.setup-ndk.outputs.ndk-path }}` to `platforms/android/scripts/build-rust-android.sh` (and export it via `$GITHUB_ENV` if useful). Verify `platforms/android/scripts/build-rust-android.sh` honors `ANDROID_NDK_HOME` first (it already does!).

#### 3. Fix `cargo-deny` in `.github/workflows/security-and-web.yml`

- **Remove** `EmbarkStudios/cargo-deny-action@...` (its musl Docker container fails with `override toolchain 'stable-x86_64-unknown-linux-musl' is not installed` against `rust-toolchain.toml`).
- **Replace** with runner-native installation + execution after `dtolnay/rust-toolchain`, `./.github/actions/setup-privatebase-git`, and `Swatinem/rust-cache`:
  ```yaml
  - name: Install cargo-deny (0.22.3)
    uses: taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd # v2
    with:
      tool: cargo-deny@0.22.3

  - name: Run cargo deny check all
    run: cargo deny check all
  ```
- **Update `workflow-sha-pin-guard`** in `.github/workflows/security-and-web.yml`:
  - Scan **both** `.github/workflows/*.yml` and `.github/actions/*/action.yml`.
  - Allow local repository composite actions matching `^\./\.github/actions/[A-Za-z0-9._/-]+$` (no `@ref`).
  - Require EVERY external `uses:` reference (`owner/repo@ref` or `owner/repo/path@ref`) to end with `@[0-9a-f]{40}$` (40 lowercase hex chars). Fail closed on any branch/tag ref or malformed local path.

---

### Seam `W7-S2` — Apple AutoFill `<= 30.00 MiB` `phys_footprint` & Board T25 Dev-Build Completion (`W7-APPLE-MEM`)

#### 1. Concrete Memory Reductions to Guarantee `phys_footprint <= 30.00 MiB` (`31_457_280` B)

Wave 6 measured `autofill` peak `phys_footprint = 31.14 MiB` (`32,655,832` B) and post-close `23.33 MiB` BEFORE the `privatebase@9ad18789` repin removed `axum`. Combined with the `9ad18789` repin, `W7-APPLE-MEM` MUST implement all four concrete reductions:

1. **Apple Post-Argon2id / Post-Lock / Post-Close Heap Reclamation (`crates/basepass-ffi/src/vault.rs`):**
   - `crates/basepass-ffi/src/lib.rs` uses `#![deny(unsafe_code)]`. Add a narrow, Apple-only helper in `crates/basepass-ffi/src/vault.rs`:
     ```rust
     #[cfg(target_vendor = "apple")]
     #[allow(unsafe_code)]
     fn release_apple_malloc_pressure() {
         // SAFETY: `malloc_zone_pressure_relief(NULL, 0)` is a documented Darwin libmalloc C API
         // (`<malloc/malloc.h>`) that synchronously purges unused/freed magazine pages across all
         // default malloc zones back to the Mach VM without invalidating any live allocations.
         unsafe extern "C" {
             fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
         }
         unsafe {
             let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
         }
     }

     #[cfg(not(target_vendor = "apple"))]
     #[inline]
     fn release_apple_malloc_pressure() {}
     ```
   - Call `release_apple_malloc_pressure()` immediately after:
     - `configure_master_password_mobile` (releases the 19 MiB Argon2id arena right after key derivation!)
     - `unlock_with_password` (releases the 19 MiB Argon2id arena right after unlock!)
     - `unlock_with_biometric` / `unlock_with_passkey_prf`
     - `lock`
     - `close`
2. **SQLite Mobile Page Cache Trim & `PRAGMA shrink_memory;` (`crates/basepass-store/src/schema.rs` + `crates/basepass-ffi/src/vault.rs`):**
   - In `crates/basepass-store/src/schema.rs` (`initialize_schema`, `VaultProfile::Mobile` branch): tighten mobile SQLite page cache from `-512` (512 KiB) to `-256` (256 KiB) with `PRAGMA cache_size = -256; PRAGMA mmap_size = 0; PRAGMA temp_store = FILE;` and execute `PRAGMA shrink_memory;` at the end of `initialize_schema` for `VaultProfile::Mobile`.
   - In `crates/basepass-ffi/src/vault.rs`: add a helper `shrink_mobile_sqlite_memory(vault: &BasePassVault)` calling `vault.privatebase().database()` (`use privatebase::sync_engine::EngineDatabaseAccess as _;`) -> `conn.execute_batch("PRAGMA shrink_memory;")` (ignoring `Locked`/closed errors cleanly), and invoke it after `unlock_with_password`, `unlock_with_biometric`, `unlock_with_passkey_prf`, and immediately before `lock` / `close`.
3. **Shrink `mobile_pq_runtime()` Thread Stack (`crates/basepass-ffi/src/vault.rs`):**
   - `privatebase@9ad18789` (commit `b57f9ab7`) verified that `ml-dsa 0.1.3` boxes its signing matrix and completes hybrid ML-DSA-65 signing on a **512 KiB** thread (~160 KiB peak in release, ~260 KiB in debug).
   - Shrink `mobile_pq_runtime()` worker `thread_stack_size` from `4 * 1024 * 1024` (4 MiB) to:
     ```rust
     #[cfg(debug_assertions)]
     const MOBILE_PQ_WORKER_STACK_BYTES: usize = 1024 * 1024; // 1 MiB in debug
     #[cfg(not(debug_assertions))]
     const MOBILE_PQ_WORKER_STACK_BYTES: usize = 512 * 1024; // 512 KiB in release/release-small
     ```
   - Keep `worker_threads(1)` and `max_blocking_threads(2)` so the AutoFill extension never spawns excess Tokio worker stacks.
4. **Release-Small Profile & Lazy Loading Audit:**
   - Verify `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs` runs strictly in `VaultProfile::Mobile` (no eager search-index hydration, no desktop sync loop), records `post_close_phys_footprint_bytes` and `lifetime_max_phys_footprint_bytes`, and frees buffers cleanly between phases.
   - Add `--profile release-small` (alongside `debug` and `release`) to `platforms/apple/Scripts/build-xcframework.sh` so the iOS AutoFill extension XCFramework can be built with `[profile.release-small]` (`opt-level = "z"`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`).
   - **Integrator note for root `Cargo.toml`:** `[profile.release-small]` already exists in root `Cargo.toml` (`inherits = "release"`, `opt-level = "z"`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"` — verify `panic` compatibility with `cargo test`; do not set `panic = "abort"` if it breaks bench/test builds, or keep current `release-small` untouched if `phys_footprint` already clears `<= 30.00 MiB` comfortably!).

#### 2. `measure-autofill-rss.sh` Jetsam-Accurate Budget Check (Strict Non-Weakening Rule)

- Budget constant remains **`30.00 MiB` (`31_457_280` bytes)**.
- In `platforms/apple/Scripts/measure-autofill-rss.sh`:
  - **Enforce:** `autofill.lifetime_max_phys_footprint_bytes <= 31_457_280` (and `autofill.peak_phys_footprint_bytes <= 31_457_280`).
  - **Measure & Report (never hide):** Continue measuring and writing `resident_size_bytes` and `peak_resident_size_bytes` into `target/apple/autofill-rss-report.json` and printing them in the stdout summary table as informational columns.
  - **Document explicitly:** Add a clear comment block in `measure-autofill-rss.sh` explaining that iOS Jetsam (`memorystatus`) enforces `phys_footprint` (`TASK_VM_INFO.phys_footprint` / `ledger.phys_footprint`) and excludes clean shared dyld-cache mappings counted by `resident_size`, AND state this exact change prominently in `lane-reports/W7-APPLE-MEM.md`.
- In `platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`:
  - Keep `let budgetBytes: UInt64 = 30 * 1024 * 1024` (`31_457_280` B).
  - Assert that `phys_footprint` after `VaultCoordinator` unlock -> lookup -> reveal -> lock -> close stays strictly under `30.00 MiB` (and confirm `postClose` does not leak upward across repeated cycles).

#### 3. Remaining Board T25 Apple Dev-Build Polish

- In `platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift`:
  - Override `didReceiveMemoryWarning()` (on `#if os(iOS)`) to immediately call `coordinator.lock()` and drop transient cached candidate arrays so the extension stays resilient under iOS memory pressure.
- Ensure `platforms/apple/BasePassApp/VaultHostView.swift` and `PrivacyShieldOverlay.swift` expose deterministic, stable SwiftUI accessibility identifiers consumed by `W7-E2E`'s `BasePassMobileUITests.swift` (**frozen cross-lane UI seam**):
  - `"basepass.lockScreen"` (root container of `lockView`)
  - `"basepass.masterPasswordField"` (already present on `SecureField`)
  - `"basepass.unlockButton"` (already present on Unlock button)
  - `"basepass.biometricUnlockButton"` (already present)
  - `"basepass.lockButton"` (already present)
  - `"basepass.privacyShield"` (root container of `PrivacyShieldOverlay`)
  - `"basepass.vaultWorkspace"` (root container of `unlockedWorkspaceView`)
  - `"basepass.searchField"` (search input in unlocked workspace)
  - `"basepass.credentialList"` (credential list container in unlocked workspace)
- Verify `platforms/apple/project.yml`, `platforms/apple/Config/*.xcconfig`, `platforms/apple/Scripts/test-rune-launch.sh`, `platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift`, and `crates/basepass-app/src/bin/basepass-ios-sim.rs` build cleanly for both macOS and iOS Simulator (`CODE_SIGNING_ALLOWED=NO`, no paid Apple Developer account required) — reading `.agents/skills/rune/SKILL.md` before touching `basepass-ios-sim.rs` or `RuneHostBridge.swift`.

---

### Seam `W7-S3` — Board T26 Android Gradle Host, `AutofillService` & `CredentialProviderService` (`W7-ANDROID`)

Goal: Make `platforms/android` build and pass both `:app:testDebugUnitTest` (Robolectric 4.14.1 on JVM) and `:app:connectedDebugAndroidTest` (API 26 & API 34 emulators in `.github/workflows/android.yml`) cleanly on the first CI run after `PRIVATEBASE_GIT_TOKEN` + NDK `r27c` are live.

**Mandatory audits & fixes for `W7-ANDROID`:**

1. **Gradle 9.9.1 + AGP 9.0.1 + Built-In Kotlin Compatibility (`platforms/android/gradle.properties`, `app/build.gradle.kts`, `scripts/bootstrap-wrapper.sh`):**
   - Mirror `robolectricVersion=4.14.1` in `platforms/android/gradle.properties` (matching `app/build.gradle.kts` fallback).
   - Audit `app/build.gradle.kts` for **AGP 9.0.1** and **Gradle 9.9.1 configuration cache (`org.gradle.configuration-cache=true`)** compatibility:
     - Ensure `StageBasePassKotlinBindingsTask` and `verifyNativeJniLibs` use Gradle Provider API (`@InputDirectory`, `@OutputDirectory`, `@Input`, `layout.projectDirectory`) with zero `project` capture inside `doLast {}` (which breaks configuration cache on Gradle 9!).
     - Ensure `compileOptions` (`VERSION_17`) and AGP 9.0.1 built-in Kotlin `jvmTarget` (`JvmTarget.JVM_17` via `kotlin { compilerOptions { jvmTarget.set(JvmTarget.JVM_17) } }` or AGP 9.0.1's `android.kotlinOptions` — note AGP 9.0 removed `kotlinOptions` in favor of `kotlin { compilerOptions { ... } }` or defaults to Java `compileOptions.targetCompatibility`! Verify and avoid deprecated/removed DSL!).
     - Verify `testOptions.unitTests.isIncludeAndroidResources = true` is set so Robolectric 4.14.1 loads `AndroidManifest.xml`, `res/xml/autofill_service.xml`, `res/xml/credential_provider_service.xml`, `res/xml/backup_rules.xml`, and `res/xml/data_extraction_rules.xml`.
     - Verify `allowMissingJniLibs` (`-Pbasepass.allowMissingJniLibs=true`) cleanly lets `:app:testDebugUnitTest` run without native `.so` binaries if invoked standalone, while full CI builds `arm64-v8a` and `x86_64` `.so` libraries via `build-rust-android.sh` first.
2. **Android NDK / Rust Cross-Build Script (`platforms/android/scripts/build-rust-android.sh`):**
   - Ensure `ANDROID_NDK_HOME` (set by `nttld/setup-ndk`) takes top priority, followed by `ANDROID_NDK_ROOT`, followed by auto-detecting the newest installed version under `$ANDROID_HOME/ndk/*`.
   - Ensure `--target-dir` / `CARGO_TARGET_DIR` is respected cleanly and `uniffi-bindgen` generates `io.basepass.ffi` Kotlin bindings matching `FfiVaultGateway.kt` (`FfiVaultHandle`, `FfiError`, `FfiPasskeyCreateRequest`, `FfiPasskeyCreateWithHashRequest`, `FfiPasskeyAssertionRequest`, `FfiPasskeyAssertionWithHashRequest`, `registerPlatformKeyStore`, `registerBiometricProvider`, `registerPasskeyAuthenticator`, `AndroidKeystoreInit`).
   - Support `--profile release-small` or `--profile debug` / `release` cleanly.
3. **Android Services & Activities Compile & Runtime Audit (`platforms/android/app/src/main/kotlin/**`):**
   - **`BasePassApplication.kt`**: verify Robolectric-safe startup (no crash when `libbasepass_ffi.so` is absent in JVM Robolectric tests — catches `UnsatisfiedLinkError` and sets `keystoreInitialized = false` cleanly; already present, verify no leaks).
   - **`MainActivity.kt`**: verify `FLAG_SECURE` is set before `setContentView`, exposes deterministic View IDs/tags/contentDescriptions (`basepass_lock_root`, `basepass_password_input`, `basepass_unlock_button`, `basepass_status_text`) for `BasePassInstrumentedE2ETest.kt`, and handles unlocked/locked state cleanly on API 26–35.
   - **`BasePassAutofillService.kt` & `AutofillAuthActivity.kt`**:
     - Verify `FLAG_SECURE` on `AutofillAuthActivity`.
     - Verify fail-closed locked behavior: when `VaultSessionManager` is locked, `onFillRequest` returns a single authentication `FillResponse` (`PendingIntent` to `AutofillAuthActivity`) and NEVER leaks credential titles, usernames, or domains.
     - Verify `AssistStructureParser.kt` & `AutofillDomainResolver.kt` reject spoofed `webDomain` from non-browser packages (`TRUSTED_BROWSER_PACKAGES`).
     - Verify API 26 compatibility (guard API 30+ `InlinePresentation` / `InlineSuggestionsRequest` behind `Build.VERSION.SDK_INT >= Build.VERSION_CODES.R` so API 26 emulator tests never throw `NoClassDefFoundError`!).
   - **`BasePassCredentialProviderService.kt` & `CredentialProviderActivity.kt` & `WebAuthnJsonCodec.kt`**:
     - Guard all API 34+ (`Build.VERSION_CODES.UPSIDE_DOWN_CAKE`) Credential Provider calls cleanly so the APK runs on API 26–33 without `VerifyError`.
     - Verify exact `androidx.credentials:credentials:1.5.0` builder signatures (`BeginGetCredentialResponse.Builder`, `BeginCreateCredentialResponse.Builder`, `PasswordCredentialEntry.Builder`, `PublicKeyCredentialEntry.Builder`, `CreateEntry.Builder`, `AuthenticationAction`, `PendingIntentHandler.retrieveProviderGetCredentialRequest`, `PendingIntentHandler.setGetCredentialResponse`, `PendingIntentHandler.retrieveProviderCreateCredentialRequest`, `PendingIntentHandler.setCreateCredentialResponse`).
     - Verify pre-hashed `clientDataHash` (32 bytes) passes through `passkeyMakeCredentialWithClientDataHash` / `passkeyGetAssertionWithClientDataHash` without double-hashing, and `PRIVILEGED_BROWSER_ALLOWLIST_JSON` validates browser origins properly.
     - Verify `FLAG_SECURE` on `CredentialProviderActivity`.
   - **`AndroidManifest.xml`**: verify `android:allowBackup="false"`, `android:fullBackupContent="@xml/backup_rules"`, `android:dataExtractionRules="@xml/data_extraction_rules"`, `BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`, and non-exported internal auth activities where required.

**Frozen Cross-Lane Seam (`W7-ANDROID` <-> `W7-E2E`):**
`W7-ANDROID` MUST preserve all public Kotlin symbols imported by `AutofillAndPolicyUnitTest.kt`, `RobolectricServicesUnitTest.kt`, and `BasePassInstrumentedE2ETest.kt`:
- `app.basepass.android.vault.{AutofillDomainResolver, BackupExclusionPolicy, BasePassVaultGateway, CredentialCandidate, GeneratedTotp, PasskeyAssertionInput, PasskeyAssertionOutput, PasskeyAssertionWithHashInput, PasskeyCreateInput, PasskeyCreateOutput, PasskeyCreateWithHashInput, RevealedCredential, VaultSessionManager}`
- `app.basepass.android.autofill.{AssistStructureParser, AutofillAuthActivity, BasePassAutofillService}`
- `app.basepass.android.credman.{BasePassCredentialProviderService, CredentialProviderActivity, WebAuthnJsonCodec}`
- `app.basepass.android.{BasePassApplication, MainActivity}`

---

### Seam `W7-S4` — Board T27 Windows 11 Passkey Plugin, `FUZZ-12`, & Unsigned Dev MSIX (`W7-WINDOWS`)

Goal: Make `crates/basepass-win-plugin` and `platforms/windows` compile, pass unit + protocol tests, and produce a valid unsigned dev MSIX cleanly in `.github/workflows/windows.yml` on `windows-2025` (MSVC + Windows 11 SDK `10.0.26100.0`).

**Mandatory deliverables for `W7-WINDOWS`:**

1. **Remediate `FUZZ-12` in `crates/basepass-win-plugin/src/ctap.rs`:**
   - **Strict RP ID syntax validation:** In `origin_from_rp_id(rp_id: &str) -> Result<String, WinPluginError>`, normalize and validate `rp_id` using `basepass_core::uri::is_valid_rp_id_syntax(rp_id)` (exact verified signature in `crates/basepass-core/src/uri/domain.rs:81`: `pub fn is_valid_rp_id_syntax(rp_id: &str) -> bool`). Reject IPv4/IPv6 literals, public suffixes (`co.uk`, `github.io`, `com`), ports, schemes, percent-encoding, whitespace, leading/trailing dots, and double dots with `WinPluginError::InvalidCbor(...)`.
   - **Recursive duplicate-key rejection in CTAP2 CBOR maps:** Currently `extract_cbor_map` rejects duplicate keys at the top-level integer map, but nested text-keyed CBOR maps (`rp`, `user`, `options`, `extensions`, `prf`, `eval`) are parsed without duplicate-key rejection. Add a helper `reject_duplicate_text_keys(entries: &[(Value, Value)], ctx: &str) -> Result<(), WinPluginError>` (or recursively validate every `Value::Map` inside `parse_cbor_root` up to a max CBOR nesting depth of `MAX_CTAP_CBOR_DEPTH = 16`, rejecting both duplicate integer keys and duplicate text keys across the entire decoded tree!).
   - **Tests in `crates/basepass-win-plugin/tests/win_plugin_protocol.rs`:** Add deterministic tests proving:
     - Public-suffix RP IDs (`"co.uk"`, `"github.io"`), IP literals (`"127.0.0.1"`, `"::1"`), and malformed RP IDs (`"evil.com:8443"`, `"https://example.com"`, `".example.com"`) are rejected with `WinPluginError::InvalidCbor`.
     - Duplicate text keys inside nested `rp` (`{"id": "good.example", "id": "evil.example"}`), `user`, `options`, and `extensions`/`prf` CBOR maps are rejected with `WinPluginError::InvalidCbor`.
     - Excessively nested CBOR payloads (`> 16` levels deep) are rejected cleanly without stack overflow.
     - Existing PQ `ML-DSA-65` (`-49`) preference + `ES256` (`-7`) fallback + `X-Wing` IPC bridge tests continue to pass.
2. **Windows 11 24H2+ MSVC Compilation Audit (`crates/basepass-win-plugin/src/{webauthn_dll.rs,com_server.rs,main.rs,handler.rs}` + `Cargo.toml`):**
   - Audit every `windows = "0.62.2"` / `windows-core = "0.62.2"` API call in `webauthn_dll.rs`, `com_server.rs`, and `main.rs` against exact `windows 0.62.2` signatures (`GUID::from_values`, `CoInitializeEx`, `CoRegisterClassObject`, `CoRevokeClassObject`, `CoUninitialize`, `IClassFactory_Vtbl`, `IUnknown_Vtbl`, `LoadLibraryExW`, `GetProcAddress`, `FreeLibrary`, `HRESULT`, `PCWSTR`, `PWSTR`, `CoTaskMemAlloc`, `CoTaskMemFree`, `GetMessageW`, `TranslateMessage`, `DispatchMessageW`).
   - Verify all `#[allow(unsafe_code)]` blocks have explicit `// SAFETY:` comments (`clippy::undocumented_unsafe_blocks = "deny"` and `unsafe_op_in_unsafe_fn = "deny"`).
   - Add `#[cfg(windows)]` unit tests in `crates/basepass-win-plugin/src/webauthn_dll.rs` / `com_server.rs` verifying:
     - `CLSID_BASEPASS_PLUGIN` GUID round-trips to `BASEPASS_PLUGIN_CLSID_STR` (`6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`).
     - `IID_IPLUGIN_AUTHENTICATOR` GUID round-trips to `IID_IPLUGIN_AUTHENTICATOR_STR` (`d26bcf6f-b54c-43ff-9f06-d5bf148625f7`).
     - `WebAuthnPluginLibrary::load()` degrades gracefully to `WinPluginError::UnsupportedWindowsBuild` when Windows 11 24H2+ plugin exports are absent on the host runner (e.g., Windows Server 2025 without client WebAuthn plugin exports) instead of panicking!
3. **Unsigned Dev MSIX Packaging (`platforms/windows/AppxManifest.xml`, `platforms/windows/scripts/build-dev-msix.ps1`, `platforms/windows/README.md`):**
   - Verify `platforms/windows/AppxManifest.xml` is valid XML against the MSIX schema:
     - Identity `Name="BaseDatum.BasePass"`, `Publisher="CN=BaseDatum Dev"`, `Version="0.1.0.0"`, `ProcessorArchitecture="x64"`.
     - Declares `basepass-app.exe` and `basepass-win-plugin.exe` COM server CLSID `6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04` (exact match to `BASEPASS_PLUGIN_CLSID_STR`).
     - All referenced logo assets (`Assets\Square44x44Logo.png`, `Assets\Square150x150Logo.png`, `Assets\StoreLogo.png`) are staged deterministically by `build-dev-msix.ps1` (copied from `assets/` if present, or synthesized as valid minimal Faience PNGs in the staging dir if `assets/` lacks exact MSIX dimensions — never modifying `assets/` itself!).
   - Verify `platforms/windows/scripts/build-dev-msix.ps1 -Configuration debug -Arch x64`:
     - Works cleanly on `windows-2025` GitHub runners with PowerShell 7 (`pwsh`).
     - Auto-discovers `MakeAppx.exe` from `${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\MakeAppx.exe` (preferring highest installed SDK `>= 10.0.26100.0`).
     - Supports `-SkipBuild` / `-Configuration debug|release` / `-Arch x64|arm64` / `-OutputPath` cleanly without requiring a signing certificate (unsigned dev MSIX; production signing is T37 out of scope).
     - Produces a verifiable `.msix` archive under `target/windows/BasePass-dev-<arch>.msix` and exits non-zero if `MakeAppx.exe` fails or any required executable/manifest is missing.

---

### Seam `W7-S5` — Import & WASM Resource-Cap Hardening (`W7-IMPORT-HARDENING`: `FUZZ-02..06`, `FUZZ-16`)

Goal: Close **every** remaining open security/fuzz finding in `docs/threat-model.md` §14 (`FUZZ-02`, `FUZZ-03`, `FUZZ-04`, `FUZZ-05`, `FUZZ-06`, `FUZZ-16`, and update `FUZZ-12` status in §14 to reflect `W7-WINDOWS`'s fix) with uniform, well-tested resource caps across KeePass/KDBX, Bitwarden, 1Password 1PUX, Proton Pass, Dashlane, FIDO CXF, Browser CSV, Generic CSV, and `basepass-wasm`.

#### 1. Shared Import Resource Limits Module (`crates/basepass-import/src/limits.rs` — NEW, re-exported from `crates/basepass-import/src/lib.rs`)

Define one single source of truth for resource caps enforced across **ALL** importers (KeePass/KDBX, Bitwarden JSON/Encrypted JSON/CSV/ZIP, 1Password 1PUX, Proton Pass, Dashlane JSON/CSV, FIDO CXF, Browser CSV, Generic CSV):

```rust
// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared resource-exhaustion and KDF ceilings enforced across all BasePass importers.

/// Maximum raw input payload size accepted by any in-memory importer (`256 MiB`).
pub const MAX_IMPORT_INPUT_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of vault items/entries accepted in a single import bundle (`50_000`).
pub const MAX_IMPORT_ENTRIES: usize = 50_000;

/// Maximum number of folders/groups/collections accepted in a single import bundle (`5_000`).
pub const MAX_IMPORT_GROUPS: usize = 5_000;

/// Maximum folder/group nesting depth before rejecting cyclic or stack-exhausting trees (`64`).
pub const MAX_GROUP_DEPTH: usize = 64;

/// Maximum uncompressed size of any single imported attachment (`64 MiB`).
pub const MAX_SINGLE_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum cumulative attachment bytes held in memory across a single import (`256 MiB`).
/// Enforced across cloned/re-referenced attachments (remediates FUZZ-04).
pub const MAX_TOTAL_ATTACHMENT_BYTES: usize = 256 * 1024 * 1024;

/// Maximum decompressed KDBX inner XML/stream payload size (`64 MiB`; remediates FUZZ-02).
pub const MAX_KDBX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum single KDBX outer TLV header field size (`1 MiB`).
pub const MAX_KDBX_HEADER_FIELD_BYTES: usize = 1024 * 1024;

/// Maximum total KDBX outer header size (`2 MiB`).
pub const MAX_KDBX_HEADER_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Maximum KeePass KDB/KDBX AES-KDF rounds (`2_000_000`; KeePass defaults are 60k–600k).
pub const MAX_KDBX_AES_ROUNDS: u64 = 2_000_000;

/// Maximum KeePass KDBX4 Argon2d/Argon2id memory (`256 MiB`; KeePassXC default is 64 MiB).
pub const MAX_KDBX_ARGON2_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum KeePass KDBX4 Argon2d/Argon2id iterations (`32`).
pub const MAX_KDBX_ARGON2_ITERATIONS: u64 = 32;

/// Maximum KeePass KDBX4 Argon2d/Argon2id parallelism lanes (`16`).
pub const MAX_KDBX_ARGON2_PARALLELISM: u32 = 16;

/// Configurable import resource caps (defaults to the canonical constants above;
/// overridable in unit tests so cap rejections run fast without allocating 64+ MiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    pub max_input_bytes: usize,
    pub max_entries: usize,
    pub max_groups: usize,
    pub max_group_depth: usize,
    pub max_single_attachment_bytes: usize,
    pub max_total_attachment_bytes: usize,
    pub max_kdbx_decompressed_bytes: usize,
    pub max_kdbx_aes_rounds: u64,
    pub max_kdbx_argon2_memory_bytes: u64,
    pub max_kdbx_argon2_iterations: u64,
    pub max_kdbx_argon2_parallelism: u32,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_IMPORT_INPUT_BYTES,
            max_entries: MAX_IMPORT_ENTRIES,
            max_groups: MAX_IMPORT_GROUPS,
            max_group_depth: MAX_GROUP_DEPTH,
            max_single_attachment_bytes: MAX_SINGLE_ATTACHMENT_BYTES,
            max_total_attachment_bytes: MAX_TOTAL_ATTACHMENT_BYTES,
            max_kdbx_decompressed_bytes: MAX_KDBX_DECOMPRESSED_BYTES,
            max_kdbx_aes_rounds: MAX_KDBX_AES_ROUNDS,
            max_kdbx_argon2_memory_bytes: MAX_KDBX_ARGON2_MEMORY_BYTES,
            max_kdbx_argon2_iterations: MAX_KDBX_ARGON2_ITERATIONS,
            max_kdbx_argon2_parallelism: MAX_KDBX_ARGON2_PARALLELISM,
        }
    }
}
```

#### 2. `ImportError` Variant (`crates/basepass-import/src/error.rs`)

Preserve all existing `ImportError` variants (`MalformedInput`, `UnsupportedFormat`, `PasswordRequired`, `WrongPassword`, `BitwardenAccountRestricted`, `ArchiveSafety`, `Store`, `Io`, `Internal`) and add a dedicated non-breaking variant for resource caps (or map clearly):

```rust
#[error("import resource limit exceeded ({format}): {detail}")]
ResourceLimitExceeded {
    format: ImportFormat,
    detail: String,
},
```
*(Verify no exhaustive `match` outside `basepass-import` breaks — note `W7-E2E` and `basepass-cli` format `ImportError` via `Display`/`?` rather than exhaustive matching, and verify via `batch_search` if desired; `ImportError` is `#[derive(Debug, Error)]`.)*

#### 3. KeePass / KDBX Hardening (`crates/basepass-import/src/keepass/mod.rs` — `FUZZ-02` & `FUZZ-06`)

Because `keepass 0.18.14` keeps `format`, `crypt`, and `compression` `pub(crate)` and performs unbounded `GzDecoder::read_to_end` + unbounded KDF execution:

1. **Pre-parse input size & outer header validation (BEFORE `keepass::Database::parse`):**
   - Reject `bytes.len() > limits.max_input_bytes` with `ImportError::ResourceLimitExceeded`.
   - Inspect signature bytes (`0x03d9a29a` + secondary `0xb54bfb65` KDB1 or `0xb54bfb67` KDBX3/4):
     - **KDB1 (`0xb54bfb65`):** Parse fixed 124-byte header: enforce `num_groups <= limits.max_groups`, `num_entries <= limits.max_entries`, `transform_rounds <= limits.max_kdbx_aes_rounds`.
     - **KDBX3 (`major == 3`):** Walk TLV `(u8 id, u16 len, [u8; len])` enforcing `len <= MAX_KDBX_HEADER_FIELD_BYTES` and cumulative header `<= MAX_KDBX_HEADER_TOTAL_BYTES`. Extract `CipherID` (2), `CompressionFlags` (3), `MasterSeed` (4), `TransformSeed` (5), `TransformRounds` (6, `u64` LE), `EncryptionIV` (7), `StreamStartBytes` (9). Enforce `TransformRounds <= limits.max_kdbx_aes_rounds` (and `> 0`).
     - **KDBX4 (`major == 4`):** Walk TLV `(u8 id, u32 len, [u8; len])` enforcing `len <= MAX_KDBX_HEADER_FIELD_BYTES` and cumulative header `<= MAX_KDBX_HEADER_TOTAL_BYTES`. Extract `CipherID` (2), `CompressionFlags` (3), `MasterSeed` (4), `EncryptionIV` (7), and parse `KdfParameters` (11) `VariantDictionary` (`u16 version`, then `(u8 type, u32 key_len, key, u32 val_len, val)` entries until type `0`):
       - `"$UUID"` == AES-KDF (`c9d9f39a-628a-4460-bf74-0d08c18a4fea` or `7c02bb82-79a7-4ac0-927d-114a00648238`): enforce `"R"` (`u64`) `<= limits.max_kdbx_aes_rounds` (and `> 0`).
       - `"$UUID"` == Argon2d (`ef636ddf-8c29-444b-91f7-a9a403e30a0c`) or Argon2id (`9e298b19-56db-4773-b23d-fc3ec6f0a1e6`): enforce `"M"` (`u64`, bytes) `<= limits.max_kdbx_argon2_memory_bytes`, `"M" >= 8 * 1024 * p`, `"M" % 1024 == 0`, `"I"` (`u64`) `<= limits.max_kdbx_argon2_iterations` (`>= 1`), `"P"` (`u32`) `<= limits.max_kdbx_argon2_parallelism` (`>= 1`). Reject unknown KDF UUIDs cleanly.
2. **Genuine Bounded GZip Decompression Check (BEFORE `keepass::Database::parse`):**
   - When `CompressionFlags == 1` (GZip) on KDBX3 or KDBX4, perform an outer-stream pre-check using the **already-locked** audited crates (`aes = "0.9.4"`, `cbc = "0.2.1"`, `chacha20 = "0.10.2"`, `twofish = "0.8.0"`, `argon2 = "0.6.0"`, `hmac = "0.13.0"`, `sha2 = "0.11.3"`, `flate2 = "1.2.0"` — zero new crates in `Cargo.lock`!):
     - Derive the composite key (password + optional keyfile XML/raw/hex) and KDF transformed key (under the already-validated KDF limits!), compute the outer cipher key, verify the KDBX4 HMAC-SHA256 header & HMAC-SHA256 blocks (or KDBX3 `StreamStartBytes` + SHA-256 hashed blocks), decrypt the outer payload into a `Zeroizing<Vec<u8>>`, and stream it through `flate2::read::GzDecoder::new(cursor).take((limits.max_kdbx_decompressed_bytes as u64) + 1)` reading into a small stack scratch buffer (counting bytes without allocating the full decompressed XML!).
     - If decompressed byte count `> limits.max_kdbx_decompressed_bytes`, immediately return `Err(ImportError::ResourceLimitExceeded { format: ImportFormat::KeePassKdbx, detail: ... })` **BEFORE** `keepass::Database::parse` is ever called!
     - If outer MAC / `StreamStartBytes` fails, return `Err(ImportError::WrongPassword { format: ImportFormat::KeePassKdbx })` cleanly (never leaking key bytes).
     - Note: zeroize all temporary derived keys & decrypted buffers via `Zeroizing<...>`.
3. **Post-parse Traversal Caps (`keepass/mod.rs`):**
   - Replace unbounded recursion in `walk_group` with an explicit depth parameter (`depth: usize`) enforcing `depth <= limits.max_group_depth` (`FUZZ-06`).
   - Enforce `group_count <= limits.max_groups` and `entry_count <= limits.max_entries`.
   - Enforce `attachment.len() <= limits.max_single_attachment_bytes` and cumulative `total_attachment_bytes <= limits.max_total_attachment_bytes` across all extracted attachments.
   - Add a `pub(crate) fn parse_keepass_kdbx_with_limits(...)` helper so unit/integration tests can exercise every single cap (entry count, group depth, attachment size, KDF rounds/memory, GZip decompression bomb!) quickly with small test limits (e.g., `max_kdbx_decompressed_bytes = 64 * 1024`) in milliseconds!

#### 4. Uniform Caps Across Bitwarden & All Other Importers + `FUZZ-03..06`

- **`crates/basepass-import/src/bitwarden/crypto.rs` (`FUZZ-03`):**
  - Tighten interactive KDF caps:
    - `pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;` (down from `10_000_000`; Bitwarden default is `600_000`)
    - `pub const MAX_ARGON2_MEMORY_MIB: u32 = 256;` (down from `1_024`; Bitwarden default is `64 MiB`)
    - `pub const MAX_ARGON2_ITERATIONS: u32 = 16;` (down from `64`; Bitwarden default is `3`)
    - `pub const MAX_ARGON2_PARALLELISM: u32 = 16;` (Bitwarden default is `4`)
- **`crates/basepass-import/src/bitwarden/{json.rs,csv.rs,zip.rs}`:**
  - Enforce `MAX_IMPORT_INPUT_BYTES`, `MAX_IMPORT_ENTRIES`, `MAX_IMPORT_GROUPS`, `MAX_SINGLE_ATTACHMENT_BYTES`, `MAX_TOTAL_ATTACHMENT_BYTES` across Bitwarden JSON, encrypted JSON (both raw envelope & decrypted payload!), CSV, and ZIP (including cumulative cloned attachment tracking if multiple items reference the same ZIP attachment path — `FUZZ-04`!).
- **`crates/basepass-import/src/onepassword/mod.rs` (`FUZZ-04`):**
  - Enforce `MAX_IMPORT_INPUT_BYTES`, `MAX_IMPORT_ENTRIES`, `MAX_IMPORT_GROUPS`, `MAX_SINGLE_ATTACHMENT_BYTES`, and **cumulative `total_attachment_bytes <= MAX_TOTAL_ATTACHMENT_BYTES` counted on EVERY attachment cloned onto an item** (stopping the shared-attachment amplification bug where N items reference the same large ZIP entry!).
- **`crates/basepass-import/src/proton/mod.rs` (`FUZZ-04` & `FUZZ-05`):**
  - Enforce `MAX_IMPORT_INPUT_BYTES`, `MAX_IMPORT_ENTRIES`, `MAX_IMPORT_GROUPS`, `MAX_SINGLE_ATTACHMENT_BYTES`, and cumulative `MAX_TOTAL_ATTACHMENT_BYTES` across cloned attachments.
  - **`FUZZ-05`:** In `parse_proton_passkey(...)`, validate every constructed `StoredPasskey` via `stored.validate()` (`basepass_core::passkey::StoredPasskey::validate`) AND convert PKCS#8 private key material into canonical CBOR `COSE_Key` (matching `bitwarden/json.rs`'s `passkey_crypto::Pkcs8` -> `CoseKey` conversion!), skipping malformed passkeys with an `ImportWarning` rather than emitting an invalid `StoredPasskey` that fails on first assertion!
- **`crates/basepass-import/src/dashlane/mod.rs`, `cxf/mod.rs`, `browser_csv/mod.rs`, `csv_generic/mod.rs`:**
  - Enforce `MAX_IMPORT_INPUT_BYTES`, `MAX_IMPORT_ENTRIES`, and `MAX_IMPORT_GROUPS` uniformly.
- **`crates/basepass-import/src/zip_guard.rs`:**
  - Ensure ZIP guard limits align with `limits::MAX_SINGLE_ATTACHMENT_BYTES` / `limits::MAX_TOTAL_ATTACHMENT_BYTES` / `limits::MAX_IMPORT_ENTRIES` while preserving all existing path-traversal, zip-bomb ratio (`100:1`), and entry-count checks.
- **Keep `parse_keepass_kdbx` and all public `basepass-import` entry-point signatures 100% backwards-compatible** (existing callers in `basepass-cli`, `basepass-app`, and `fuzz` continue to compile with zero signature changes; `ImportLimits::default()` is applied automatically).

#### 5. WASM Branded Viewer Pre-Deserialization Caps (`crates/basepass-wasm/src/viewer.rs` — `FUZZ-16`)

- Add explicit byte caps BEFORE `postcard::from_bytes` / `serde_json::from_str`:
  - `pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;` (64 KiB)
  - `pub const MAX_REQUEST_ANSWERS_JSON_BYTES: usize = 128 * 1024;` (128 KiB)
- Reject oversized `manifest_bytes` or `answers_json` immediately with a clean `ViewerError` / `JsValue` error before invoking `postcard` or `serde_json`.
- Add unit tests in `crates/basepass-wasm/src/viewer.rs` (or `crates/basepass-wasm/tests/viewer_limits.rs`) proving oversized inputs are rejected without panicking.

#### 6. Update `docs/threat-model.md` §14 + Fuzz Corpus Seeds

- Update the `docs/threat-model.md` §14 findings table for `FUZZ-02`, `FUZZ-03`, `FUZZ-04`, `FUZZ-05`, `FUZZ-06`, `FUZZ-12` *(remediated in `W7-WINDOWS`)*, and `FUZZ-16` to **`Fixed (Wave 7)`** with exact remediation references.
- Add small adversarial seed files under `fuzz/corpus/import_parsers/` (KDBX high-KDF header seed, KDBX deep-group / oversized-field seed, Bitwarden excessive-KDF seed) and `fuzz/corpus/cbor_authdata/` (nested duplicate-key CTAP2 seed, public-suffix RP ID seed).
- Keep `fuzz/fuzz_targets/import_parsers.rs` compiling cleanly and exercising `parse_keepass_kdbx` + all capped importers.

---

### Seam `W7-S6` — Close E2E Suite Gaps for Board T34, T35, and T36 (`W7-E2E`)

Goal: Close every concrete E2E gap documented in `lane-reports/W5-E2E-{DESKTOP,MOBILE,WEB}.md`, `lane-reports/W5-INTEGRATION.md`, and `lane-reports/W6-INTEGRATION.md` while keeping **100% disjoint ownership** (zero edits to product `src/` files or `Cargo.toml`).

#### 1. Board T34 — Desktop E2E Gaps

- **`crates/basepass-ssh/tests/e2e_desktop_ssh.rs` *(NEW)*:**
  - Closes `W5-E2E-DESKTOP §8 #1`: direct end-to-end tests of `basepass-ssh`'s real `BasePassSshAgent` / Git `SSHSIG` flow (`sign_git_sshsig` + `verify_git_sshsig` or `SshAgentSession` / `BasePassSshAgent` `request_identities` + `sign_request` with `ed25519` and `rsa-sha2-256/512`, hard rejection of legacy `ssh-rsa` SHA-1, locked-vault fail-closed behavior, and zero private-key leakage in errors/debug).
  - Read `crates/basepass-ssh/src/lib.rs` and existing `crates/basepass-ssh/tests/` before writing to match exact public signatures!
- **`crates/basepass-mcp/tests/e2e_desktop_mcp.rs` *(NEW)*:**
  - Closes desktop MCP/agent-seat E2E gap: verifies `basepass-mcp` / `basepass-agent` fail-closed behavior when locked, read-only metadata tool queries never expose raw passwords/TOTP/private keys, secret-reveal requires explicit owner approval policy, and loopback-only binding refuses non-loopback addresses.
  - Read `crates/basepass-mcp/src/lib.rs` and existing `crates/basepass-mcp/tests/` before writing to match exact public signatures!
- **`crates/basepass-app/tests/e2e_desktop_rune.rs`:**
  - Read `.agents/skills/rune/SKILL.md` first!
  - Verify all 30 named scenes render cleanly across all 4 contrast modes AND at `2.0x` text/font scale with zero clipping, zero overflow, and zero Carnelian colors.
  - Add E2E scene test verifying passkey PRF unlock `E2006` error banner UX (non-secret message, actionable recovery fallback, vault stays locked).
- **`crates/basepass-cli/tests/e2e_desktop_cli.rs`:**
  - Add CLI E2E coverage for `basepass import` rejecting adversarial KDBX/Bitwarden inputs that exceed `W7-S5` resource caps (e.g., excessive Bitwarden KDF iterations and malformed/oversized KDBX header) with a clear non-zero exit and zero secret leakage.
- **`crates/basepass-store/tests/e2e_desktop_vault.rs`:**
  - Add E2E verification of Travel Mode hiding non-travel-safe vaults/items + Emergency Access grant/wait/revoke lifecycle + Send burn-after-read / expiry hard-deletion invariants if not already covered (read the full file first to avoid duplicating existing tests).

#### 2. Board T35 — Mobile E2E Gaps

- **`crates/basepass-ffi/tests/e2e_mobile_ffi.rs`:**
  - Add explicit E2E coverage for:
    1. Pre-hashed 32-byte `clientDataHash` WebAuthn creation & assertion with PQ `ML-DSA-65` (`-49`) AND classical `ES256` (`-7`), plus rejection of non-32-byte `clientDataHash` (`31` / `33` bytes).
    2. `E2006` all-zero PRF output hard rejection (confirming `privatebase@9ad18789` Ask #3 end-to-end through `FfiVaultHandle`).
    3. Repeated unlock -> lookup -> lock -> close cycle confirming vault returns to locked state with zero leaked search results.
- **`platforms/apple/Tests/BasePassUITests/BasePassMobileUITests.swift`:**
  - Closes `W5-E2E-MOBILE §8 #2`: assert against the frozen `VaultHostView` / `PrivacyShieldOverlay` accessibility identifiers from `W7-S2` (`basepass.lockScreen`, `basepass.masterPasswordField`, `basepass.unlockButton`, `basepass.privacyShield`, `basepass.vaultWorkspace`, `basepass.searchField`, `basepass.credentialList`) in addition to secure-field redaction and Dynamic Type `2.0x`.
- **`platforms/apple/Tests/BasePassUnitTests/{BasePassSharedTests,BasePassCredentialProviderTests}.swift`:**
  - Add tests verifying PQ `ML-DSA-65` (`-49`) algorithm preference over `ES256` (`-7`), locked-state fail-closed credential provider behavior, and zero secret leakage in Swift error descriptions.
- **`platforms/android/app/src/test/kotlin/app/basepass/android/{AutofillAndPolicyUnitTest,RobolectricServicesUnitTest}.kt` & `platforms/android/app/src/androidTest/kotlin/app/basepass/android/BasePassInstrumentedE2ETest.kt`:**
  - Expand `RobolectricServicesUnitTest.kt` to cover `AssistStructureParser` username/password/OTP form classification, `AutofillAuthActivity` `FLAG_SECURE`, `CredentialProviderActivity` `FLAG_SECURE`, `WebAuthnJsonCodec` pre-hashed `clientDataHash` round-trip + invalid `rpId` rejection, and `BasePassAutofillService` fail-closed locked response.
  - Keep `BasePassInstrumentedE2ETest.kt` 100% compatible with BOTH API 26 (`minSdk`) and API 34 (`CredentialProviderService`) emulators in `.github/workflows/android.yml` (guard API 34+ assertions with `if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)` so API 26 emulator runs cleanly without skipping the core app/Autofill/FLAG_SECURE/KeyStore tests!).

#### 3. Board T36 — Browser Extension & Web Portals E2E Gaps (`e2e/web/**`)

- Closes `W5-E2E-WEB §8`:
  1. **`e2e/web/fixtures/portal_server.ts` & `e2e/web/playwright/portals_browser.spec.ts` & `e2e/web/tests/web_portals_e2e.test.ts`:**
     - Bind loopback consistently on `127.0.0.1` (`http://127.0.0.1:<port>`) rather than `localhost` to eliminate IPv4/IPv6 dual-stack flakes (`W5-E2E-WEB §8 #3`).
     - Test Send burn-after-read (`max_views = 1` -> second fetch returns `410 Gone`), wrong-password decryption failure (zero plaintext leaked), Request `32_765`-byte encrypted payload cap (`413 Payload Too Large` on `32_766` bytes), and strict CSP headers (`default-src 'none'` / no external origins / zero `unsafe-eval`).
  2. **`e2e/web/playwright/extension_chromium.spec.ts` & `e2e/web/playwright/extension_firefox.spec.ts` & `e2e/web/tests/extension_bundle_e2e.test.ts`:**
     - Expand Chromium Playwright E2E beyond overlay mount/dismiss to exercise:
       - Login form autofill injection on `fixtures/login.html` + honeypot hidden-field refusal (honeypot stays empty).
       - Cross-origin iframe autofill refusal on `fixtures/iframe-host.html` / `fixtures/iframe-child.html`.
       - WebAuthn passkey hook interception on `fixtures/passkey.html` advertising PQ `ML-DSA-65` (`-49`) alongside `ES256` (`-7`) and confirming strict origin binding.
       - Built MV3 manifest CSP & permission hygiene checks (zero `<all_urls>` leaks where scoped, zero remote script execution, zero `unsafe-eval`).
     - Keep `npm --prefix e2e/web test` (zero-install Node 22+ `node --experimental-strip-types --test`) AND `npm --prefix e2e/web run typecheck` AND `npm --prefix e2e/web run typecheck:playwright` passing cleanly.

---

## 7. Acyclic Crate Dependency DAG

Wave 7 adds **zero new workspace crates** and **zero new workspace edges**:

```text
privatebase @ 9ad18789   (external git pin — zero axum in sync-engine/ffi)
  ├── basepass-crypto
  ├── basepass-core         (basepass-crypto)
  ├── basepass-theme        (rune-free core tokens; optional rune adapter)
  ├── basepass-ipc          (basepass-crypto; X-Wing PQ local IPC)
  ├── basepass-store        (basepass-core, basepass-crypto, privatebase)
  ├── basepass-platform     (basepass-core, basepass-crypto, basepass-ipc, privatebase)
  ├── basepass-import       (basepass-core, basepass-crypto, basepass-store, privatebase)
  ├── basepass-watchtower   (basepass-core, basepass-crypto, basepass-store)
  ├── basepass-ssh          (basepass-core, basepass-crypto, basepass-platform, basepass-store)
  ├── basepass-agent        (basepass-core, basepass-crypto, basepass-store, agent-seat)
  ├── basepass-mcp          (basepass-agent, basepass-ipc, basepass-platform, basepass-store, rmcp)
  ├── basepass-native-host  (basepass-core, basepass-ipc, basepass-platform)
  ├── basepass-cli          (basepass-core, basepass-crypto, basepass-store, basepass-import, basepass-watchtower, basepass-ipc, basepass-platform, basepass-ssh)
  ├── basepass-ffi          (basepass-core, basepass-crypto, basepass-store, basepass-platform, privatebase; NO axum, NO rune)
  ├── basepass-win-plugin   (basepass-core, basepass-crypto, basepass-ipc, basepass-platform; NO rune)
  ├── basepass-wasm         (basepass-core, basepass-crypto; wasm32-unknown-unknown, NO rune)
  └── basepass-app          (rune @ 9f5126a8 — ONLY GUI crate depending on rune)
```

---

## 8. Verified Third-Party Crate, Action & Tooling Versions

All versions and 40-char commit SHAs below were verified directly against `Cargo.lock`, `index.crates.io`, and `github.com` on 2026-12-30.

### 8.1 Rust Crates

| Crate | Verified Version | Status / Usage |
| :--- | :--- | :--- |
| `privatebase` (git) | `9ad18789e12e7ff8739926d3b8c96e4a4879fa7e` | Root workspace pin (`BaseDatum/privatebase`) |
| `rune` (git) | `9f5126a8ce8e92dda7b061b36487900e30b3219a` | Root workspace pin (`anomalyco/rune`) |
| `ssh-agent-lib` | **`0.7.0-rc.0`** | **Verified 2026-12-30:** `0.7.0` final is NOT published on crates.io; keep `0.7.0-rc.0` in `basepass-ssh`. |
| `keepass` | `0.18.14` (manifest `0.18.9` -> locked `0.18.14`) | `basepass-import` (`features = ["save_kdbx4"]`); `W7-IMPORT-HARDENING` may tighten manifest pin to `0.18.14`. |
| `flate2` | `1.2.0` | Already in `Cargo.lock`; `W7-IMPORT-HARDENING` may add directly to `crates/basepass-import/Cargo.toml` for bounded KDBX GZip pre-check. |
| `aes` / `cbc` | `0.9.4` / `0.2.1` | Already in `crates/basepass-import/Cargo.toml` and `Cargo.lock` (`cipher 0.5.3`). |
| `chacha20` / `twofish` | `0.10.2` / `0.8.0` | Already in `Cargo.lock` (`cipher 0.5.3`); `W7-IMPORT-HARDENING` may add to `crates/basepass-import/Cargo.toml` for KDBX3/4 outer cipher pre-check. |
| `argon2` / `hmac` / `sha2` | `0.6.0` / `0.13.0` / `0.11.3` | Already in `crates/basepass-import/Cargo.toml` and `Cargo.lock`. |
| `windows` / `windows-core` | `0.62.2` / `0.62.2` | Already in `crates/basepass-win-plugin/Cargo.toml` and `Cargo.lock`. |
| `cargo-deny` (CLI) | **`0.22.3`** | Verified latest on crates.io and `taiki-e/install-action` manifest; used in `security-and-web.yml`. |

### 8.2 GitHub Actions (All 40-Character SHA-Pinned)

| Action | Verified 40-Char SHA | Tag / Role |
| :--- | :--- | :--- |
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4` |
| `actions/setup-node` | `49933ea5288caeca8642d1e84afbd3f7d6820020` | `v4` |
| `actions/setup-java` | `cf277c60eb25467037889841efdb72551f06f6c3` | `v4` |
| `actions/cache` | `0057852bfaa89a56745cba8c7296529d2fc39830` | `v4` |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | `v4` |
| `actions/download-artifact` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | `v4` |
| `dtolnay/rust-toolchain` | `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` | `stable` |
| `Swatinem/rust-cache` | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | `v2` |
| `taiki-e/install-action` | `fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd` | `v2` (`cargo-deny@0.22.3`, `wasm-pack`, `cargo-audit`, etc.) |
| `gradle/actions/setup-gradle` | `ed408507eac070d1f99cc633dbcf757c94c7933a` | `v4` |
| `nttld/setup-ndk` | `ed92fe6cadad69be94a966a7ee3271275e62f779` | **`v1.6.0` (NEW — verified 2026-12-30; installs NDK `r27c`)** |
| `reactivecircus/android-emulator-runner` | `a421e43855164a8197daf9d8d40fe71c6996bb0d` | `v2` |
| `./.github/actions/setup-privatebase-git` | *(local composite action)* | **NEW — configures `PRIVATEBASE_GIT_TOKEN` git `insteadOf` + `CARGO_NET_GIT_FETCH_WITH_CLI=true`** |

*(Retired in Wave 7: `EmbarkStudios/cargo-deny-action` is removed from `.github/workflows/security-and-web.yml`.)*

### 8.3 Platform Tooling Versions

| Platform | Tooling | Pinned Version |
| :--- | :--- | :--- |
| Android | Gradle / AGP / JDK | Gradle `9.9.1`, AGP `9.0.1` (built-in Kotlin), JDK `17` (Temurin), NDK `r27c` (`27.2.12479018`) |
| Android Libraries | `androidx.credentials` / `jna` / `robolectric` | `1.5.0` / `5.17.0` / `4.14.1` |
| Apple | XcodeGen / iOS & macOS deployment targets | XcodeGen `>= 2.42`, iOS `17.0+`, macOS `14.0+` |
| Windows | Runner / Windows SDK | `windows-2025`, Windows 11 SDK `10.0.26100.0` (`MakeAppx.exe`), `windows` `0.62.2` |
| Web E2E | Node / TypeScript / Playwright | Node `22+`, `typescript ^5.8.3`, `@playwright/test ^1.52.0` |

---

## 9. Named Headless Rune Scenes (All 30 Preserved)

All 30 named headless Rune scenes established in Waves 3–6 MUST remain intact, cleanly rendered across all 4 contrast modes (`dark`, `light`, `dark_contrast`, `light_contrast`) and `2.0x` scale, with zero layout overflow or clipped text:
`locked`, `vault_list`, `item_detail`, `item_edit`, `quick_access`, `settings`, `onboarding`, `recovery_kit`, `generator`, `trash`, `search_results`, `watchtower`, `shared_vaults`, `shared_vault_members`, `import_wizard`, `export_backup`, `passkey_list`, `send_create`, `send_list`, `request_create`, `request_list`, `ssh_keys`, `emergency_access`, `travel_mode`, `agent_seats`, `mcp_activity`, `compact_vault_list`, `compact_item_detail`, `compact_lock`, `compact_quick_access`.

---

## 10. Mandatory Lane Report Template (`lane-reports/W7-<LANE>.md`)

Every writer lane MUST create `lane-reports/W7-<LANE>.md` with these exact sections:

```markdown
<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 7 Lane Report — <LANE>

## 1. Summary
<2–4 sentences describing what was implemented and which Wave 7 contract seams / board tasks were closed.>

## 2. Files Created or Modified
- `path/to/file` — <short description>

## 3. Contract Seams & Acceptance Criteria
- [ ] Seam `W7-S...` requirements verified by static inspection
- [ ] Zero forbidden files touched
- [ ] Zero `cargo` / `rustc` / `gradle` / `xcodebuild` / test / mutating `git` commands executed
- [ ] (W7-APPLE-MEM only) Explicit statement of the Jetsam-accurate `phys_footprint <= 30.00 MiB` enforcement check and `resident_size` informational reporting

## 4. Post-Quantum Audit (Mandatory)
- **Post-quantum mechanisms preserved/added:** <exact primitives & crates>
- **Still classical (and why):** <explicit list with external standard/interoperability rationale, or "None in this lane's scope">

## 5. Cross-Lane Requests & Integrator Notes
- <Any root `Cargo.toml`, `Cargo.lock`, `xcodegen`, or follow-up check needed by the Integrator, or "None">

## 6. Residual Risks / CI-Only Verification Items
- <Items that require Linux/Windows/Android GitHub Actions runners to validate>
```

---

## 11. Integrator Gate

After all 6 writer lanes finish, the **Integrator** performs a seam review (`lane-reports/W7-SEAM-REVIEW.md`), reconciles `Cargo.toml`/`Cargo.lock` and `xcodegen generate` (if `project.yml` changed), and runs the following verification gate **sequentially** on Machine `333` (`CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`):

### 11.1 Local Gate on Machine `333` (macOS arm64)

1. **Ownership & hygiene check:** Verify zero file overlap, zero forbidden `xtask/`/`assets/` edits, zero `todo!()`, zero `#[ignore]` regressions, zero unpinned external GitHub Actions across `.github/workflows/*.yml` and `.github/actions/*/action.yml`, and zero echoed `PRIVATEBASE_GIT_TOKEN`.
2. **Formatting & workspace check:**
   - `cargo fmt --all -- --check`
   - `cargo check --workspace --all-targets`
   - `cargo clippy --workspace --all-targets -- -D warnings`
3. **Rust test suite (targeted/full workspace):**
   - `cargo test -p basepass-import` (including all new KeePass/KDBX GZip bomb, KDF cap, group depth, entry count, Bitwarden, 1PUX, Proton Pass, Dashlane, CXF, CSV cap tests)
   - `cargo test -p basepass-wasm` (including `FUZZ-16` pre-deserialization cap tests)
   - `cargo test -p basepass-win-plugin` (including `FUZZ-12` RP ID syntax + nested duplicate-key CBOR tests)
   - `cargo test -p basepass-ssh --test e2e_desktop_ssh`
   - `cargo test -p basepass-mcp --test e2e_desktop_mcp`
   - `cargo test -p basepass-app --test e2e_desktop_rune`
   - `cargo test -p basepass-cli --test e2e_desktop_cli`
   - `cargo test -p basepass-store --test e2e_desktop_vault`
   - `cargo test -p basepass-ffi --test e2e_mobile_ffi`
   - `cargo test --workspace` (confirm 0 failures, 0 regressions)
4. **WASM & Fuzz compile gates:**
   - `cargo check -p basepass-wasm --target wasm32-unknown-unknown`
   - `cargo check --manifest-path fuzz/Cargo.toml --bins`
5. **Supply chain & dependency hygiene:**
   - `cargo deny check all`
   - `cargo tree -d` (confirm no unintended duplicate `privatebase`/`rune`/`zbus`/`axum`/`flate2`/`cipher` graphs)
6. **Apple AutoFill `<= 30.00 MiB` `phys_footprint` & T25 dev-build gate:**
   - `platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` -> **MUST pass with `lifetime_max_phys_footprint_bytes <= 31_457_280` (`<= 30.00 MiB`)** and report `resident_size_bytes` transparently.
   - `platforms/apple/Scripts/build-xcframework.sh --profile release-small` (or `debug`) + `xcodebuild test` for `BasePassUnitTests` (including `AutoFillMemoryBudgetTests`, `BasePassSharedTests`, `BasePassCredentialProviderTests`) and macOS/iOS Simulator UI tests (`BasePassMobileUITests`, `BasePassRuneLaunchUITests`) where Simulator runtime is available on Machine `333`.
7. **Web E2E local gate:**
   - `npm --prefix e2e/web run typecheck`
   - `npm --prefix e2e/web run typecheck:playwright`
   - `npm --prefix e2e/web test`

### 11.2 CI-Only Matrix Checks (Verified on GitHub Actions Once `PRIVATEBASE_GIT_TOKEN` Secret Is Configured)

- `ci.yml`: `fmt`, `linux-rust-and-desktop` (Ubuntu 24.04), `wasm32`, `fuzz-compile`
- `android.yml`: `android-build-and-robolectric` (NDK `r27c`, Gradle `9.9.1`, AGP `9.0.1`, Robolectric `4.14.1`) + `android-emulator` (API 26 & API 34)
- `apple.yml`: `macos-and-ios-simulator` (`macos-15`)
- `windows.yml`: `windows-msvc-and-msix` (`windows-2025`, `basepass-win-plugin` MSVC compile/test + unsigned dev MSIX via `MakeAppx.exe`)
- `security-and-web.yml`: `supply-chain-security` (`cargo-deny@0.22.3` on runner), `web-extension-and-e2e` (Chromium + Firefox Playwright), `workflow-sha-pin-guard`

---

## 12. Resolved Decisions & Known Risks

1. **Private Base CI auth without leaking tokens:** Solved via `.github/actions/setup-privatebase-git/action.yml` using `PRIVATEBASE_GIT_TOKEN`, `::add-mask::`, `git config --global url."https://x-access-token:${PRIVATEBASE_GIT_TOKEN}@github.com/BaseDatum/".insteadOf "https://github.com/BaseDatum/"`, and `CARGO_NET_GIT_FETCH_WITH_CLI=true`. Never echoes the token or rewritten URL; fails fast with a clear setup error when the secret is unset (e.g. untrusted fork PRs).
2. **`cargo-deny` container vs `rust-toolchain.toml`:** Solved by replacing `EmbarkStudios/cargo-deny-action` with runner-native `cargo-deny@0.22.3` via `taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd`.
3. **iOS AutoFill 30 MiB Jetsam margin:** Combining `privatebase@9ad18789`'s `axum` removal, Apple `malloc_zone_pressure_relief(NULL, 0)` after Argon2id/lock/close, `PRAGMA cache_size = -256; PRAGMA shrink_memory;`, and shrinking `mobile_pq_runtime` worker stack from 4 MiB to 512 KiB in release directly targets the 1.14 MiB overshoot seen in Wave 6 (`31.14 MiB` -> well below `30.00 MiB`).
4. **KDBX decompression bomb defense without forking `keepass`:** `keepass 0.18.14` keeps `compression` and `format` `pub(crate)`, so `W7-IMPORT-HARDENING` pre-validates KDB/KDBX3/KDBX4 outer headers and performs a bounded `flate2::read::GzDecoder::take(MAX_KDBX_DECOMPRESSED_BYTES + 1)` pre-check using the exact audited cipher/KDF crates already locked in `Cargo.lock`.
5. **Windows Server 2025 vs Windows 11 24H2+ `webauthn.dll` plugin exports:** `windows-2025` GitHub runners build and unit-test `basepass-win-plugin` and package the unsigned dev MSIX via `MakeAppx.exe`, while runtime plugin COM registration (`WebAuthNPluginAddAuthenticator`) requires a Windows 11 24H2+ client desktop; `WebAuthnPluginLibrary::load()` therefore returns `WinPluginError::UnsupportedWindowsBuild` gracefully when those DLL exports are absent.
6. **`ssh-agent-lib 0.7.0` final availability:** Verified still at `0.7.0-rc.0` on 2026-12-30; tracked for post-Wave-7 bump once upstream tags `0.7.0` final.
