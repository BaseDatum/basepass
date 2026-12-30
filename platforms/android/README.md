<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Android (`platforms/android`)

Native Android host application, Android 8.0+ (`API 26+`) `AutofillService`, and Android 14+ (`API 34+`) `CredentialProviderService` consuming CiphArx's Rune-free, MCP-free `cipharx-ffi` crate over UniFFI `0.31.0` and JNA.

## Architecture & Security Boundaries

- **Zero Server Component:** All vault storage, sync, and cryptography run client-side over Private Base (`pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, project `16b298ce987a15b1100107555f7a8ca2`).
- **Rune-Free & MCP-Free Native Library:** Links only `libcipharx_ffi.so` (`crates/cipharx-ffi`), with zero `rune` or `rmcp` symbols. `MainActivity` exposes `RuneHostBridge` as a forward seam for embedding `dev.rune.RuneView` later.
- **Privacy & Storage Hardening:**
  - `MainActivity`, `AutofillAuthActivity`, and `CredentialProviderActivity` set `WindowManager.LayoutParams.FLAG_SECURE` before `setContentView`.
  - `CipharxApplication` and `MainActivity.onStop()` lock the vault immediately on backgrounding and `Intent.ACTION_SCREEN_OFF`, evicting decryption keys and RAM search indices.
  - `AndroidManifest.xml` enforces `android:allowBackup="false"`, `res/xml/data_extraction_rules.xml`, and `res/xml/full_backup_content.xml` excluding all vault SQLite databases, `-wal`/`-shm`/`-journal` sidecars, and `.privatebase-lock` files from both cloud backup and device-to-device transfer.
  - `AutofillDomainResolver` only accepts `webDomain` values from explicitly allowlisted browsers (`TRUSTED_BROWSER_PACKAGES`); non-browser apps resolve strictly to `androidapp://<packageName>`.
  - `CipharxAutofillService` and `CipharxCredentialProviderService` fail closed when the vault is locked and never log passwords, TOTP codes, or passkey secrets.
- **Canonical Faience Design Tokens:** Imports read-only `platforms/android/tokens/CipharxTokens.kt` (`com.basedatum.cipharx.tokens.CipharxTokens`) directly via Gradle `sourceSets` without modifying generated files.

## Prerequisites

- **JDK 17+** (`JvmTarget.JVM_17`)
- **Gradle 9.1+** (`gradle/wrapper/gradle-wrapper.properties` targets `9.9.1`)
- **Android SDK** (`compileSdk = 35`, `targetSdk = 35`, `minSdk = 26`)
- **Android NDK r27c (`27.2.12479018`):** Resolved in priority order `ANDROID_NDK_HOME` -> `ANDROID_NDK_ROOT` -> `ANDROID_NDK_LATEST_HOME` -> newest `$ANDROID_HOME/ndk/*`.
- **`cargo-ndk`** (`cargo install cargo-ndk --locked`) and Rust targets:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  ```

## Building Native Rust Libraries & UniFFI Kotlin Bindings

```bash
# Build all three Android ABIs (arm64-v8a, armeabi-v7a, x86_64) + UniFFI Kotlin bindings:
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  bash platforms/android/scripts/build-rust-android.sh --profile debug

# Build size-optimized mobile release libraries (`[profile.release-small]`):
CARGO_BUILD_JOBS=4 bash platforms/android/scripts/build-rust-android.sh \
  --profile release-small --target-dir /Users/sky/Develop/skymoore/basepass/target

# On hosts without Android NDK, generate Kotlin bindings only from the host cdylib:
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  bash platforms/android/scripts/build-rust-android.sh --bindings-only
```

`platforms/android/app/build.gradle.kts` automatically stages:
- `target/bindings/kotlin/com/basedatum/cipharx/ffi/cipharx_ffi.kt` (applying the UniFFI `0.31` `u16` checksum mask workaround from `mozilla/uniffi-rs#2939`)
- `target/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libcipharx_ffi.so`

## Building & Testing the Android App

```bash
# Optional: materialize ./gradlew wrapper scripts using local Gradle 9.9.1
bash platforms/android/scripts/bootstrap-wrapper.sh

# Assemble debug APK (uses standard Android debug keystore)
cd platforms/android
./gradlew :app:assembleDebug

# Run Robolectric 4.14.1 JVM unit tests (can run without native .so via -Pcipharx.allowMissingJniLibs=true)
./gradlew :app:testDebugUnitTest -Pcipharx.allowMissingJniLibs=true

# Run instrumented tests on API 26 / API 34 emulator
./gradlew :app:connectedDebugAndroidTest
```

Release signing is intentionally left as environment-variable placeholders (`CIPHARX_ANDROID_KEYSTORE_PATH`, `CIPHARX_ANDROID_KEYSTORE_PASSWORD`, `CIPHARX_ANDROID_KEY_ALIAS`, `CIPHARX_ANDROID_KEY_PASSWORD`). Distribution and Play Store submission are out of scope for Wave 7.
