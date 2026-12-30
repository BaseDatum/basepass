<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W5-ANDROID

**Board task:** T26 (`W5-ANDROID` — Android Gradle host, `AutofillService`, and API 34+ `CredentialProviderService` consuming `basepass-ffi`)
**Contract:** `docs/contracts/wave-5.md` (Seam W5-S0, Seam W5-S2, Sections 5, 8, 10, 12)
**Mode:** NO-COMPILE writer lane (no `cargo`, `rustc`, `gradle`, or mutating `git` commands executed).

---

## 1. Summary & Owned Files Written

Implemented the complete BasePass Android application, `AutofillService` (API 26+), and `CredentialProviderService` (API 34+) under `platforms/android`, consuming the frozen Rune-free/MCP-free `basepass-ffi` UniFFI `0.31.0` facade and read-only `platforms/android/tokens/BasePassTokens.kt` without modifying `crates/basepass-ffi/src/`, `platforms/android/tokens/BasePassTokens.kt`, `app/src/test/**`, or `app/src/androidTest/**`.

### Owned Files Created
- `platforms/android/settings.gradle.kts` — Root Gradle settings (`basepass-android`, `include(":app")`, `google()` + `mavenCentral()`).
- `platforms/android/build.gradle.kts` — Root Gradle plugin declarations (`com.android.application` `9.0.1`, built-in Kotlin support).
- `platforms/android/gradle.properties` — AndroidX, JDK 17, configuration cache, and verified dependency version pins.
- `platforms/android/gradle/wrapper/gradle-wrapper.properties` — Gradle `9.9.1` distribution configuration (`>= 9.1.0` required by AGP `9.0.1`).
- `platforms/android/scripts/build-rust-android.sh` — `cargo-ndk` cross-compilation (`arm64-v8a`, `armeabi-v7a`, `x86_64`, API 26, `CARGO_BUILD_JOBS=4`, MCP off), `llvm-nm` symbol verification (`JNI_OnLoad`, `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`, `basepass_android_init_keystore`, `uniffi_basepass_ffi_fn_func_basepass_ffi_version`, zero `rmcp`/`rune` symbols), and `basepass-bindgen --language kotlin` generation (including `--bindings-only` mode for non-NDK hosts).
- `platforms/android/scripts/bootstrap-wrapper.sh` — Helper to materialize `gradlew`, `gradlew.bat`, and `gradle-wrapper.jar` via local Gradle `9.9.1`.
- `platforms/android/app/build.gradle.kts` — AGP `9.0.1` app module (`namespace = "app.basepass.android"`, `applicationId = "app.basepass.android"`, `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26`, `JvmTarget.JVM_17`), read-only `../tokens` source set, `StageBasePassKotlinBindingsTask` with exact `mozilla/uniffi-rs#2939` `u16` checksum mask regex, `StageBasePassJniLibsTask`, env-var-only release signing placeholder, and verified dependencies.
- `platforms/android/app/proguard-rules.pro` — R8/ProGuard keep rules for JNA, `io.basepass.ffi.**`, `AndroidKeystoreInit.nativeInit`, platform adapters, and Autofill / Credential Manager entry points.
- `platforms/android/app/src/main/AndroidManifest.xml` — Application (`allowBackup="false"`, `dataExtractionRules`, `fullBackupContent`), `MainActivity`, `AutofillAuthActivity`, `CredentialProviderActivity`, `BasePassAutofillService` (`BIND_AUTOFILL_SERVICE`), and `BasePassCredentialProviderService` (`BIND_CREDENTIAL_PROVIDER_SERVICE`, `tools:targetApi="upside_down_cake"`).
- `platforms/android/app/src/main/res/xml/data_extraction_rules.xml` — API 31+ exclusion of all vault SQLite/WAL/SHM/journal/lock/sidecar data from both `<cloud-backup>` and `<device-transfer>`.
- `platforms/android/app/src/main/res/xml/full_backup_content.xml` — API 26–30 Auto Backup exclusion of all vault files.
- `platforms/android/app/src/main/res/xml/autofill_service.xml` — Autofill metadata (`settingsActivity`, `supportsInlineSuggestions="true"`).
- `platforms/android/app/src/main/res/xml/credential_provider.xml` — Declares `android.credentials.TYPE_PASSWORD_CREDENTIAL` and `androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL`.
- `platforms/android/app/src/main/res/values/strings.xml` — Non-emoji UI strings and accessibility labels.
- `platforms/android/app/src/main/res/values/themes.xml` & `platforms/android/app/src/main/res/values-night/themes.xml` — Faience light/dark `AppCompat` themes aligned with `BasePassTokens`.
- `platforms/android/app/src/main/res/drawable/{ic_basepass_mark,ic_launcher_background,ic_lock,ic_lock_open,ic_shield_check,ic_key}.xml` — Canonical BasePass Faience mark vector drawable and paired status icons (WCAG 1.4.1).
- `platforms/android/app/src/main/res/mipmap-anydpi-v26/{ic_launcher,ic_launcher_round}.xml` — Adaptive launcher icons.
- `platforms/android/app/src/main/res/layout/item_autofill_dataset.xml` — Faience-styled `RemoteViews` presentation layout for Autofill dropdown datasets.
- `platforms/android/app/src/main/kotlin/io/basepass/ffi/AndroidKeystoreInit.kt` — Exact JNI bridge (`@JvmStatic external fun nativeInit(context: Context): Boolean`) loading `basepass_ffi` and initializing `encrypted-sqlite`'s `AndroidKeyStore`.
- `platforms/android/app/src/main/kotlin/app/basepass/android/vault/BasePassVaultGateway.kt` — Frozen Seam W5-S2 `BasePassVaultGateway` interface and secret-redacted data classes (`CredentialCandidate`, `RevealedCredential`, `GeneratedTotp`, `PasskeyCreateInput`, `PasskeyCreateOutput`, `PasskeyAssertionInput`, `PasskeyAssertionOutput`).
- `platforms/android/app/src/main/kotlin/app/basepass/android/vault/FfiVaultGateway.kt` — Concrete `BasePassVaultGateway` wrapping UniFFI `FfiVaultHandle` (`openMobile`, `shutdown`, `19 MiB` mobile Argon2id, biometric/Passkey-PRF unlock, lookup, reveal, TOTP, passkeys) + process-wide `VaultSessionManager`.
- `platforms/android/app/src/main/kotlin/app/basepass/android/vault/AutofillDomainResolver.kt` — Frozen Seam W5-S2 `AutofillDomainResolver` (`TRUSTED_BROWSER_PACKAGES` + anti-spoofing `resolveTargetUri`).
- `platforms/android/app/src/main/kotlin/app/basepass/android/vault/BackupExclusionPolicy.kt` — Frozen Seam W5-S2 `BackupExclusionPolicy` (`EXCLUDED_DATABASE_PATTERNS` + `isSensitiveVaultFile`).
- `platforms/android/app/src/main/kotlin/app/basepass/adapters/BasePassAndroidBiometricProvider.kt` — `FfiBiometricProvider` over `AndroidKeyStore` 256-bit `AES/GCM/NoPadding` (`setInvalidatedByBiometricEnrollment(true)`) + framework `BiometricPrompt` `CryptoObject`.
- `platforms/android/app/src/main/kotlin/app/basepass/adapters/BasePassAndroidPasskeyAuthenticator.kt` — `FfiPasskeyAuthenticator` over `androidx.credentials.CredentialManager`.
- `platforms/android/app/src/main/kotlin/app/basepass/adapters/BasePassAndroidPlatformKeyStore.kt` — `FfiPlatformKeyStore` over Google Play Services Block Store (`16.4.0`) with graceful `isAvailable() == false` fallback on de-Googled devices.
- `platforms/android/app/src/main/kotlin/app/basepass/android/BasePassApplication.kt` — Early `AndroidKeystoreInit.init`, `registerPlatformKeyStore`, background activity counter auto-lock, and `ACTION_SCREEN_OFF` lock receiver.
- `platforms/android/app/src/main/kotlin/app/basepass/android/RuneHostBridge.kt` — Forward seam prepared for embedding `dev.rune.RuneView` without pulling Rune into Wave 5.
- `platforms/android/app/src/main/kotlin/app/basepass/android/MainActivity.kt` — `FLAG_SECURE` before `setContentView`, `onStop()` auto-lock, Faience host shell styled via `BasePassTokens`, unlock/configure/biometric/passkey-PRF/lookup/settings actions.
- `platforms/android/app/src/main/kotlin/app/basepass/android/autofill/AssistStructureParser.kt` — Pure JVM-testable `AssistStructure` field classifier & iterative tree walker delegating URI resolution to `AutofillDomainResolver`.
- `platforms/android/app/src/main/kotlin/app/basepass/android/autofill/BasePassAutofillService.kt` — API 26+ `AutofillService` with fail-closed lock gating, deferred per-item reveal, API 30+ inline IME suggestion support, and honest `onSaveRequest`.
- `platforms/android/app/src/main/kotlin/app/basepass/android/autofill/AutofillAuthActivity.kt` — `FLAG_SECURE` unlock & dataset reveal activity.
- `platforms/android/app/src/main/kotlin/app/basepass/android/credman/WebAuthnJsonCodec.kt` — Pure W3C WebAuthn JSON codec preserving RP COSE algorithms (including PQ `-49`/`-48`) and canonical origin resolution.
- `platforms/android/app/src/main/kotlin/app/basepass/android/credman/BasePassCredentialProviderService.kt` — API 34+ `androidx.credentials.provider.CredentialProviderService` handling `onBeginGetCredentialRequest`, `onBeginCreateCredentialRequest`, and `onClearCredentialStateRequest`.
- `platforms/android/app/src/main/kotlin/app/basepass/android/credman/CredentialProviderActivity.kt` — API 34+ `FLAG_SECURE` activity handling `PendingIntentHandler` unlock, password reveal, passkey assertion, and passkey creation ceremonies.
- `platforms/android/README.md` — Build, architecture, and verification documentation.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen Seam W5-S0 and Seam W5-S2 signatures were implemented verbatim:

- **JNI Symbol Match (`crates/basepass-ffi/src/android_jni.rs:50`):**
  - `io.basepass.ffi.AndroidKeystoreInit` exposes `@JvmStatic external fun nativeInit(context: Context): Boolean` (resolves exact ART symbol `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`), `init(context: Context): Boolean`, `isInitialized(): Boolean`, `isNativeLibraryLoaded(): Boolean`.
- **UniFFI `0.31.0` Bindings Match (`crates/basepass-ffi/uniffi.toml` + `src/*.rs`):**
  - Consumes package `io.basepass.ffi` (`basepass_ffi.kt`), `FfiVaultHandle.openMobile`, `shutdown()` (Kotlin rename of `close`), `FfiException` (UniFFI Kotlin error suffix rename of `FfiError`), `FfiBiometricProvider`, `FfiPasskeyAuthenticator`, `FfiPlatformKeyStore`, `registerPlatformKeyStore`, `defaultClientConfig`, `basepassFfiVersion`, and all 7 `Ffi*` records.
  - Applies exact `mozilla/uniffi-rs#2939` `u16` checksum mask regex in `StageBasePassKotlinBindingsTask`.
- **Frozen Seam W5-S2 (`package app.basepass.android.vault`):**
  - `interface BasePassVaultGateway`: `isLocked()`, `lock()`, `unlockWithPassword(password)`, `lookupForUri(uri)`, `revealCredential(itemId, nowUnixSecs)`, `generateTotp(itemId, nowUnixSecs)`, `passkeyMakeCredential(req, nowMs)`, `passkeyGetAssertion(req)`, `shutdown()`.
  - `object AutofillDomainResolver`: `TRUSTED_BROWSER_PACKAGES: Set<String>` and `resolveTargetUri(packageName: String, webDomain: String?, webScheme: String?): String?`.
  - `object BackupExclusionPolicy`: `EXCLUDED_DATABASE_PATTERNS: List<String>` and `isSensitiveVaultFile(filename: String): Boolean`.
- **Seam Divergences:** None. Every frozen signature, package name, and XML identifier matches Section 6.2 verbatim.

---

## 3. Dependency Asks (for Integrator)

No Rust `Cargo.toml` changes are requested (`basepass-ffi` stays 100% frozen). All Gradle dependencies declared inside owned `platforms/android/app/build.gradle.kts` match Contract Section 8 verbatim:
- Plugin: `com.android.application` `9.0.1` (AGP 9.0.1 built-in Kotlin; Gradle `9.9.1`, JDK `17`)
- Runtime:
  - `net.java.dev.jna:jna:5.17.0@aar`
  - `org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2`
  - `org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2`
  - `androidx.credentials:credentials:1.5.0`
  - `androidx.credentials:credentials-play-services-auth:1.5.0`
  - `androidx.work:work-runtime-ktx:2.10.0`
  - `androidx.startup:startup-runtime:1.2.0`
  - `com.google.android.gms:play-services-auth-blockstore:16.4.0`
  - `androidx.core:core-ktx:1.15.0`
  - `androidx.appcompat:appcompat:1.7.0`
- Tests (for `W5-E2E-MOBILE`):
  - `junit:junit:4.13.2`
  - `androidx.test:core:1.6.1`, `androidx.test:runner:1.6.2`, `androidx.test.ext:junit:1.2.1`

---

## 4. Glue / Non-Owned File Requests (for Integrator)

1. **`.gitignore` (Integrator-owned, per Contract §11 A.1):**
   Ensure Android Gradle build caches and outputs are gitignored:
   ```gitignore
   platforms/android/.gradle/
   platforms/android/build/
   platforms/android/app/build/
   platforms/android/local.properties
   ```
2. **Optional Gradle Wrapper Scripts (`platforms/android/gradlew`, `platforms/android/gradlew.bat`, `platforms/android/gradle/wrapper/gradle-wrapper.jar`):**
   Because `W5-ANDROID` is a NO-COMPILE lane (and `gradlew`/`gradlew.bat` sit outside Section 5's `gradle/wrapper/**` glob), we committed `gradle/wrapper/gradle-wrapper.properties` (`9.9.1`) and `scripts/bootstrap-wrapper.sh`. If checked-in wrapper binaries are desired on `main`, the integrator may run `bash platforms/android/scripts/bootstrap-wrapper.sh` on a Gradle 9.1+ host.
3. **Integrator Static Checks on Machine `333` (per Contract §11 B.8):**
   - `xmllint --noout` on `AndroidManifest.xml`, `data_extraction_rules.xml`, `full_backup_content.xml`, `autofill_service.xml`, `credential_provider.xml`
   - `cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- generate --library target/debug/libbasepass_ffi.dylib --language kotlin --config crates/basepass-ffi/uniffi.toml --out-dir target/bindings/kotlin` to confirm generated `io/basepass/ffi/basepass_ffi.kt` signatures match our Kotlin call sites.

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Source
- `crates/basepass-ffi/{Cargo.toml,uniffi.toml,src/*.rs,tests/ffi_facade.rs}` — exact UniFFI exports, `FfiVaultHandle` methods, `FfiError` variants, callback traits, and `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`.
- `~/.cargo/registry/src/.../uniffi_bindgen-0.31.0/src/bindings/kotlin/` (`mod.rs`, `gen_kotlin/{mod,primitives}.rs`, `templates/{Error,Object,Record,Interface,CallbackInterface}Template.kt`, `templates/macros.kt`) — confirmed `io/basepass/ffi/basepass_ffi.kt` output path, `FfiError -> FfiException` naming, `FfiVaultHandle.openMobile` companion suspend method, `shutdown` rename, `ULong`/`UInt`/`ByteArray` primitive mappings.
- `/Users/sky/Develop/BaseDatum/privatebase` (`f51b6f8f`) — verified AGP `9.0.1`, Gradle `9.1+`, `JvmTarget.JVM_17`, `u16` checksum mask regex (`mozilla/uniffi-rs#2939`), `AndroidBiometricProvider.kt`, `PasskeyAuthenticatorAndroid.kt`, `RecoveryPlatformKeyAndroid.kt`, `AndroidKeystoreInit.java`, and `scripts/sdk/build-android.sh`.
- `platforms/android/tokens/BasePassTokens.kt` — verified `app.basepass.tokens.BasePassTokens`, `BasePassPalette`, and `BasePassTokens.Metrics`.
- Static XML well-formedness (`xmllint --noout`) and shell script syntax (`bash -n`) verified locally on all created XML and shell files.

### Assumed / Not Executed on Machine `333` (NO-COMPILE + No Android NDK/SDK)
- Android NDK / `cargo-ndk` cross-compilation of `libbasepass_ffi.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) — not run (no Android NDK or `cargo-ndk` on Machine `333`).
- Gradle `assembleDebug`, `testDebugUnitTest`, and `connectedDebugAndroidTest` (API 26 / API 34 emulator) — not run (NO-COMPILE lane + no Android SDK/emulator on Machine `333`).
- `androidx.credentials:credentials:1.5.0` provider APIs (`CredentialProviderService`, `PendingIntentHandler`, `PasswordCredentialEntry.Builder`, `PublicKeyCredentialEntry.Builder`, `CreateEntry.Builder`, `AuthenticationAction`, `CallingAppInfo.getOrigin`) — cross-checked against official AndroidX Credential Manager 1.5.0 documentation; awaiting live Gradle/javac compilation on an Android CI runner.

---

## 6. Tests Written

Per Contract Section 5, `platforms/android/app/src/test/**` and `platforms/android/app/src/androidTest/**` are exclusively owned by **`W5-E2E-MOBILE`** (zero overlap). To enable full JVM and instrumented testing without an Android emulator for pure logic, `W5-ANDROID` structured all security-critical Android code behind pure, injectable seams consumed by `W5-E2E-MOBILE`:
- `app.basepass.android.vault.BasePassVaultGateway` (mockable async gateway interface)
- `app.basepass.android.vault.AutofillDomainResolver` (pure browser allowlist & anti-spoofing URI resolver)
- `app.basepass.android.vault.BackupExclusionPolicy` (pure sensitive vault file matcher)
- `app.basepass.android.autofill.AssistStructureParser` (`AutofillNodeDescriptor` pure field classifier)
- `app.basepass.android.credman.WebAuthnJsonCodec` (pure W3C WebAuthn JSON & Base64URL codec)

Static checks performed in this lane (zero compilation / zero mutating git):
- `xmllint --noout` across all 16 Android XML files (`AndroidManifest.xml`, `res/xml/*.xml`, `res/values*/*.xml`, `res/drawable/*.xml`, `res/mipmap-anydpi-v26/*.xml`, `res/layout/*.xml`).
- `bash -n` across `platforms/android/scripts/build-rust-android.sh` and `platforms/android/scripts/bootstrap-wrapper.sh`.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Active
- **Vault Encryption, Hashing & Mobile KDF (via `basepass-ffi` / `basepass-store` / Private Base):** `XChaCha20-Poly1305` & `AES-256-GCM-SIV` (256-bit Grover-safe), `BLAKE3` (256-bit), and `Argon2id` (`KdfTargetProfile::MobileLowMemory`: `19 MiB, t=4, p=1`).
- **Private Base Sync & Transport (inherited via `basepass-ffi`):** X-Wing (`X25519 + ML-KEM-768`) key exchange and `ML-DSA-65 + Ed25519` strict AND-gate composite signatures.
- **Stored Website & App Passkeys (`CredentialProviderActivity` + `WebAuthnJsonCodec` -> `basepass-ffi`):** Preserves RP `pubKeyCredParams` COSE algorithms verbatim (including NIST FIPS 204 `ML-DSA-65` COSE `-49` and `ML-DSA-44` COSE `-48`); `basepass-core`'s default `pq-passkeys` feature selects ML-DSA whenever offered by the Relying Party.

### Still Classical (Approved External / OS-Hardware Exceptions)
| Primitive / Protocol | Where Used | External Standard / OS-Hardware Reason |
|---|---|---|
| `AndroidKeyStore` `AES-256-GCM` + `BiometricPrompt.CryptoObject` | `BasePassAndroidBiometricProvider.kt`, `encrypted-sqlite` AndroidKeyStore | Android hardware keystore & biometric authentication API (API 28+); wraps 256-bit symmetric key material (Grover-safe 256-bit key). |
| Google Play Services Block Store E2EE | `BasePassAndroidPlatformKeyStore.kt` | Android GMS restore-only cloud key backup API; degrades cleanly to unavailable on de-Googled devices. |
| WebAuthn Classical Algorithms (`ES256 / -7`, `EdDSA / -8`, `RS256 / -257`) | `BasePassCredentialProviderService.kt`, `CredentialProviderActivity.kt`, `BasePassAndroidPasskeyAuthenticator.kt` | Fallback only when an external Relying Party or Android Credential Manager platform authenticator does not yet advertise ML-DSA (`-49`/`-48`). |
| RFC 6238 / RFC 4226 TOTP (`HMAC-SHA1` legacy fallback) | `FfiVaultGateway.revealCredential` / `generateTotp` | Forced by external TOTP relying parties. |

---

## 8. Open Questions / Risks

1. **Direct Password Saving from Autofill (`onSaveRequest`) & Credential Manager (`CreatePasswordRequest`):**
   - Per Contract §12 Q2, `crates/basepass-ffi/src/` is frozen in Wave 5 without a `put_item` write method, `list_credential_identities()`, or `sync_for_at_most(timeout_ms)`. Both `BasePassAutofillService.onSaveRequest` and `CredentialProviderActivity` (`ACTION_CREATE_PASSWORD`) fail honestly with clear user messages rather than pretending to save credentials. Adding `put_item` + `sync_for_at_most` in a post-Wave-5 FFI PR will enable direct Autofill/Credential Manager password saving and `WorkManager` bounded background sync.
2. **Privileged Browser Allowlist Certificate Digests for `CallingAppInfo.getOrigin`:**
   - `BasePassCredentialProviderService.PRIVILEGED_BROWSER_ALLOWLIST_JSON` ships a valid empty JSON allowlist (`{"apps":[]}`) in Wave 5 so Credential Manager native-app flows and `getOrigin` calls never throw JSON parse errors. Production builds should bundle Google/Mozilla/Brave/Edge/Samsung browser APK signing-certificate SHA-256 digests (matching the FIDO privileged apps list) so third-party browsers can supply verified web origins during Credential Manager ceremonies.
3. **Android NDK / AGP 9.0.1 CI Verification:**
   - Machine `333` lacks Android NDK, `cargo-ndk`, and an Android SDK/emulator. First compilation on an Android CI runner should verify `build-rust-android.sh`, `:app:testDebugUnitTest`, `:app:assembleDebug`, and API 26/34 emulator tests (`:app:connectedDebugAndroidTest`).
