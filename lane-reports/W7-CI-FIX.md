<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 7 Lane Report — W7-CI-FIX

## 1. Summary

Implemented frozen Seam `W7-S1` across all 5 GitHub Actions workflows and a new reusable composite action to unblock every CI failure observed on commit `8c88d7f`. Created `.github/actions/setup-privatebase-git/action.yml` to configure read-only `PRIVATEBASE_GIT_TOKEN` git `insteadOf` authentication with `::add-mask::` and `CARGO_NET_GIT_FETCH_WITH_CLI=true`, wired it immediately after `actions/checkout` in all 8 Cargo-invoking jobs across all 5 workflows, pinned Android NDK `r27c` (`27.2.12479018`) via `nttld/setup-ndk@ed92fe6cadad69be94a966a7ee3271275e62f779`, replaced the musl Docker `EmbarkStudios/cargo-deny-action` with runner-native `cargo-deny@0.22.3` via `taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd`, and extracted + hardened `workflow-sha-pin-guard` in `.github/workflows/security-and-web.yml` to validate both `.github/workflows/*.yml` and `.github/actions/**/action.yml`.

## 2. Files Created or Modified

- `.github/actions/setup-privatebase-git/action.yml` — Created reusable cross-platform (`shell: bash`) composite action implementing Seam `W7-S1` §1 verbatim: fails fast if `PRIVATEBASE_GIT_TOKEN` is empty, masks the token with `::add-mask::`, configures `git config --global url."https://x-access-token:${PRIVATEBASE_GIT_TOKEN}@github.com/BaseDatum/".insteadOf "https://github.com/BaseDatum/"` without ever printing it, and exports `CARGO_NET_GIT_FETCH_WITH_CLI=true` to `GITHUB_ENV`.
- `.github/workflows/ci.yml` — Wired `./.github/actions/setup-privatebase-git` immediately after `actions/checkout` (and before `Swatinem/rust-cache` / any `cargo` step) in all 4 jobs: `fmt`, `linux-rust-and-desktop`, `wasm32`, and `fuzz-compile`.
- `.github/workflows/android.yml` — Wired `./.github/actions/setup-privatebase-git` immediately after `actions/checkout` in `android-build-and-robolectric` (leaving Cargo-free `android-emulator` untouched); replaced the brittle preinstalled-NDK lookup with pinned `nttld/setup-ndk@ed92fe6cadad69be94a966a7ee3271275e62f779 # v1.6.0` (`ndk-version: r27c`, `add-to-path: "true"`, `link-to-sdk: "true"`), verified and exported `ANDROID_NDK_HOME` to `GITHUB_ENV`, and passed `ANDROID_NDK_HOME: ${{ steps.setup-ndk.outputs.ndk-path }}` to `platforms/android/scripts/build-rust-android.sh --profile debug`.
- `.github/workflows/apple.yml` — Wired `./.github/actions/setup-privatebase-git` immediately after `actions/checkout` (before `dtolnay/rust-toolchain` and `Swatinem/rust-cache`) in `macos-and-ios-simulator`.
- `.github/workflows/windows.yml` — Wired `./.github/actions/setup-privatebase-git` immediately after `actions/checkout` (before `dtolnay/rust-toolchain` and `Swatinem/rust-cache`) in `windows-msvc-and-msix`; also updated the unsigned dev MSIX verification/upload step to detect either `target/windows/BasePass-dev-x64.msix` (Seam `W7-S4`) or legacy `target/windows-msix/x64-debug/BasePass-Dev-x64.msix` and export the resolved path via `MSIX_PATH` in `GITHUB_ENV`.
- `.github/workflows/security-and-web.yml` — Extracted `workflow-sha-pin-guard` into a dedicated Cargo-free job scanning `.github/workflows/*.{yml,yaml}` and `.github/actions/**/action.{yml,yaml}` (allowing only local `^\./\.github/actions/[A-Za-z0-9._/-]+$` paths without `..` or `@` and requiring strict `@[0-9a-f]{40}$` on all external actions); in `supply-chain-security`, wired `./.github/actions/setup-privatebase-git` immediately after `actions/checkout`, added `Swatinem/rust-cache` after `dtolnay/rust-toolchain`, removed `EmbarkStudios/cargo-deny-action`, and installed/ran runner-native `cargo-deny@0.22.3` via `taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd # v2`.
- `lane-reports/W7-CI-FIX.md` — Created this Wave 7 lane report.

## 3. Contract Seams & Acceptance Criteria

- [x] Seam `W7-S1` requirements verified by static inspection (Ruby `YAML.load_file` syntax check across all 6 YAML files, Python `workflow-sha-pin-guard` check confirming 43 external 40-char lowercase SHA pins + 8 validated local composite action references across 6 files, exact step ordering check confirming `setup-privatebase-git` runs immediately after `actions/checkout` and before `Swatinem/rust-cache` / `cargo` in all 8 Cargo-invoking jobs, zero remaining `EmbarkStudios` references, zero `git config --list` or `set -x` token-exposure patterns, and SPDX headers on all 7 owned files)
- [x] Zero forbidden files touched (only the 7 paths owned by `W7-CI-FIX` in Contract §5)
- [x] Zero `cargo` / `rustc` / `gradle` / `xcodebuild` / test / mutating `git` commands executed
- [x] Least-privilege `permissions: contents: read` preserved on every workflow and job; zero server/backend/publishing/production-signing steps added

## 4. Post-Quantum Audit (Mandatory)

- **Post-quantum mechanisms preserved/added:** No cryptographic code was modified by this CI-only lane. All CI workflows preserve continuous build and test enforcement of BasePass's post-quantum primitives across Linux, Android, Apple, Windows, and WASM32: Private Base `privatebase@9ad18789` (`ML-KEM-768` / `X-Wing` + `ML-DSA-65` + `XChaCha20-Poly1305` + `BLAKE3` + `Argon2id`), `basepass-ipc` `X-Wing`, WebAuthn FIPS 204 `ML-DSA-65` (`-49`) / `ML-DSA-44` (`-48`) preference, and Watchtower PQ TLS (`X25519MLKEM768`). Fixing `PRIVATEBASE_GIT_TOKEN` auth, Android NDK `r27c`, and runner-native `cargo-deny@0.22.3` restores live CI verification of all PQ suites and supply-chain checks.
- **Still classical (and why):**
  - **Git commit SHAs (40-char hex SHA-1) in GitHub Actions `uses:` pins:** Required by GitHub Actions' immutable commit-pinning syntax and Git's SHA-1 object model; enforced across `.github/workflows/*.yml` and `.github/actions/**/action.yml` by `workflow-sha-pin-guard`.
  - **GitHub HTTPS transport auth (`x-access-token` over TLS):** Standard GitHub git-over-HTTPS authentication boundary for fetching the pinned `BaseDatum/privatebase.git` repository; no custom cryptography.

## 5. Cross-Lane Requests & Integrator Notes

- **Repository secret prerequisite (`PRIVATEBASE_GIT_TOKEN`):** Before pushing Wave 7 to trigger GitHub Actions, verify that the GitHub repository (or organization) secret `PRIVATEBASE_GIT_TOKEN` is configured with read-only `contents:read` access to `BaseDatum/privatebase`.
- **Windows MSIX output path coordination (`W7-WINDOWS`):** `.github/workflows/windows.yml` currently checks both `target/windows/BasePass-dev-x64.msix` (Contract §6 Seam `W7-S4`) and legacy `target/windows-msix/x64-debug/BasePass-Dev-x64.msix` so it works cleanly regardless of whether `W7-WINDOWS` switches the default output directory in `platforms/windows/scripts/build-dev-msix.ps1`. During seam review, the Integrator may confirm the final default path emitted by `W7-WINDOWS` (no change required unless restricting to a single path is desired).
- **Existing job ID in `security-and-web.yml`:** The Playwright job retains its existing Wave 6 job ID `web-and-extension-e2e` (Contract §6/§11.2 casually referred to `web-extension-and-e2e` while specifying `workflow-sha-pin-guard`). `workflow-sha-pin-guard` is now its own top-level job alongside `supply-chain-security` and `web-and-extension-e2e`.
- **No root `Cargo.toml`, `Cargo.lock`, `deny.toml`, or `xcodegen` changes requested** by `W7-CI-FIX`.

## 6. Residual Risks / CI-Only Verification Items

- **Live `PRIVATEBASE_GIT_TOKEN` fetch across all 3 runner OSes (`ubuntu-24.04`, `macos-15`, `windows-2025`):** Static validation confirms shell syntax, `::add-mask::`, and `CARGO_NET_GIT_FETCH_WITH_CLI=true`, but actual GitHub Actions execution (especially Git Bash `~/.gitconfig` `insteadOf` translation for MSVC `cargo` on `windows-2025` and `Swatinem/rust-cache` cache hit/miss interaction) requires a live GitHub Actions run with `PRIVATEBASE_GIT_TOKEN` populated.
- **Untrusted fork PRs:** By design (Contract §12 #1), pull requests from external forks do not receive `secrets.PRIVATEBASE_GIT_TOKEN` and will fail fast at `Configure Private Base git auth` with a clear `::error::` diagnostic, while `workflow-sha-pin-guard` and `web-and-extension-e2e` still run without requiring the secret.
- **Android NDK `r27c` installation & `cargo-ndk@4.1.2` cross-compilation (`android.yml`):** Live download of NDK `r27c` via `nttld/setup-ndk@ed92fe6cadad69be94a966a7ee3271275e62f779`, `steps.setup-ndk.outputs.ndk-path` propagation to `build-rust-android.sh`, and Gradle 9.9.1 + Robolectric 4.14.1 + API 26/34 emulator execution require the `ubuntu-24.04` GitHub Actions runner.
- **Runner-native `cargo-deny@0.22.3` (`security-and-web.yml`):** Actual binary installation via `taiki-e/install-action` and `cargo deny check all` execution against `deny.toml` + `BaseDatum/privatebase@9ad18789` require the `ubuntu-24.04` GitHub Actions runner (or local `cargo-deny` in the Integrator Gate).
