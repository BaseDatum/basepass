<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W5-E2E-MOBILE

**Board task(s):** T35 (Mobile End-to-End Test Suite: Rust `basepass-ffi`, Apple XCTest/XCUITest, Android JUnit/AndroidX Instrumented)
**Contract:** `docs/contracts/wave-5.md` (Section 5, Section 6.7 / Seam W5-S7, Sections 8, 10, 12)
**Mode:** NO-COMPILE writer lane (no `cargo`, `rustc`, `xcodebuild`, `gradle`, or mutating `git` commands run)

---

## 1. Summary & Owned Files Written

All files written fall strictly within `W5-E2E-MOBILE`'s Section 5 ownership (zero non-owned files modified, zero `xtask/`/`assets/`/generated token files touched):

1. `crates/basepass-ffi/tests/e2e_mobile_ffi.rs` (`#![forbid(unsafe_code)]`) — Rust mobile FFI E2E integration test suite covering `19 MiB` mobile Argon2id master password lifecycle, biometric enroll/deny/short-secret/unlock, M22 Passkey PRF enroll/unlock (`E2006` non-reproducible/zero PRF rejection & `E2007` sole-factor refusal), eTLD+1 URI lookup with soft-deleted item exclusion, secret-redacted reveal (`Login` + `ApiCredential`) & RFC 6238 SHA-1/SHA-256 TOTP vectors, PQ (`ML-DSA-65` `-49`, `ML-DSA-44` `-48`) + classical (`ES256` `-7`) passkeys with cryptographic signature verification and monotone `sign_count` (`1 -> 2 -> 3`), origin/PSL rejections, Apple Keychain Access Group validation & platform-gated `Owner`/`Reader` checks, `FfiPlatformKeyStore` registration/adapter round-trip, and public-only `FfiClientConfig` invariants.
2. `platforms/apple/Tests/BasePassUnitTests/BasePassSharedTests.swift` — Apple XCTest unit tests verifying `BasePassAppGroupConfig` constants/validation/path-traversal-safe DB URL resolution, `CredentialServiceMapper` domain/URL normalization & unsafe-scheme rejection, `BasePassTokens` dark/light/contrast palette parity & metrics, `RevealedCredential`/`GeneratedTotp` secret redaction, and `BasePassVaultClient` mock lifecycle (lock/unlock, lookup, reveal, TOTP, PQ `ML-DSA-65` passkey & monotone counter, `close()`).
3. `platforms/apple/Tests/BasePassUnitTests/BasePassCredentialProviderTests.swift` — Apple XCTest unit tests exercising AutoFill password/TOTP/passkey flows via `ASCredentialServiceIdentifier` + `CredentialServiceMapper` + `BasePassVaultClient`, locked-vault fail-closed enforcement across all 5 credential/passkey methods, PQ `ML-DSA-65` preference vs classical `ES256` fallback, and lookalike-domain isolation.
4. `platforms/apple/Tests/BasePassUITests/BasePassMobileUITests.swift` — Apple XCUITest simulator UI suite (`@MainActor`) covering launch health, background/foreground privacy shield lifecycle (`XCUIDevice.shared.press(.home)` on iOS), unlock secure-field non-disclosure & search responsiveness, and Dynamic Type `UICTContentSizeCategoryAccessibilityExtraLarge` (~2.0x) accessibility labels & hit targets.
5. `platforms/android/app/src/test/kotlin/app/basepass/android/AutofillAndPolicyUnitTest.kt` — Android JUnit 4 pure-JVM unit tests verifying `AutofillDomainResolver.TRUSTED_BROWSER_PACKAGES`, spoofed `webDomain` rejection on untrusted native apps, unsafe-scheme rejection, `BackupExclusionPolicy.EXCLUDED_DATABASE_PATTERNS` & `isSensitiveVaultFile`, `BasePassTokens` Faience ARGB constants & selector parity, `RevealedCredential`/`GeneratedTotp` `toString()` redaction, and the full `BasePassVaultGateway` contract (`runBlocking`).
6. `platforms/android/app/src/androidTest/kotlin/app/basepass/android/BasePassInstrumentedE2ETest.kt` — AndroidX instrumented E2E suite (`AndroidJUnit4`) for API 26 & API 34+ emulators verifying `AndroidKeystoreInit.init(context)` JNI loading, `allowBackup == false` + `data_extraction_rules.xml` & `full_backup_content.xml` `<exclude>` tags, `BasePassAutofillService` (`BIND_AUTOFILL_SERVICE`) & `BasePassCredentialProviderService` (`BIND_CREDENTIAL_PROVIDER_SERVICE`) manifest registration, `MainActivity` `WindowManager.LayoutParams.FLAG_SECURE`, and live `FfiVaultGateway` 19 MiB unlock + PQ `ML-DSA-65` & classical `ES256` passkey ceremonies + `shutdown()`.

---

## 2. Public API Exposed & Frozen Seam Compliance

This lane is a test-only lane and exposes **zero** product APIs.

**Frozen seam compliance (zero divergences):**
- **Seam W5-S0 (`basepass-ffi` UniFFI `0.31.0`):** Every call in `e2e_mobile_ffi.rs` and `BasePassInstrumentedE2ETest.kt` matches `crates/basepass-ffi/src/{lib,vault,types,callbacks,keychain,config,error,adapters,android_jni}.rs` and `crates/basepass-ffi/uniffi.toml` verbatim (`FfiVaultHandle::open_mobile`/`from_vault`, `configure_master_password_mobile`, `configure_biometric_mobile`, `unlock_with_biometric`, `enroll_passkey_prf`, `unlock_with_passkey_prf`, `lookup_for_uri`, `reveal_credential`, `generate_totp`, `passkey_make_credential`, `passkey_get_assertion`, `close()` / Kotlin `shutdown()`, `configure_apple_keychain_sharing`, `current_apple_keychain_sharing`, `register_platform_key_store`, `default_client_config`, `resolve_client_config`, `basepass_ffi_version`).
- **Seam W5-S1 (`platforms/apple/`):** Verified directly against `W5-APPLE`'s `BasePassShared/{BasePassModels,BasePassAppGroup,CredentialServiceMapper}.swift` and `platforms/apple/project.yml`. All protocol methods on `BasePassVaultClient`, all DTO initializers (`CredentialCandidate`, `RevealedCredential`, `GeneratedTotp`, `PasskeyCreateInput`, `PasskeyCreateOutput`, `PasskeyAssertionInput`, `PasskeyAssertionOutput`), `BasePassAppGroupConfig`, `CredentialServiceMapper`, and `BasePassTokens` match 1:1.
- **Seam W5-S2 (`platforms/android/`):** Verified directly against `W5-ANDROID`'s `app/build.gradle.kts`, `AndroidManifest.xml`, `res/xml/{data_extraction_rules,full_backup_content}.xml`, `io/basepass/ffi/AndroidKeystoreInit.kt`, `app/basepass/android/MainActivity.kt`, and `app/basepass/android/vault/{BasePassVaultGateway,FfiVaultGateway,AutofillDomainResolver,BackupExclusionPolicy}.kt`. All package names, service intent actions (`android.service.autofill.AutofillService`, `android.service.credentials.CredentialProviderService`), permissions, DTO constructors, and `AndroidKeystoreInit.init(context)` match 1:1.

---

## 3. Dependency Asks (for Integrator)

**None.**
- `crates/basepass-ffi/tests/e2e_mobile_ffi.rs` uses **only** existing dependencies and dev-dependencies already declared in `crates/basepass-ffi/Cargo.toml` (`base64`, `basepass-core`, `basepass-crypto`, `basepass-ffi`, `basepass-store`, `passkey-crypto`, `passkey-types`, `privatebase`, `serde_json`, `tokio`, `tempfile`). Zero new crates added; `basepass-ffi` remains 100% Rune-free and `rmcp`-free.
- `platforms/apple/Tests/**` uses **only** Apple SDK frameworks (`XCTest`, `Foundation`, `AuthenticationServices`) plus `BasePassShared` and `BasePassTokens` already wired in `platforms/apple/project.yml`.
- `platforms/android/app/src/{test,androidTest}/**` uses **only** dependencies already declared in `platforms/android/app/build.gradle.kts` (`junit:junit:4.13.2`, `org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2`, `androidx.test:core:1.6.1`, `androidx.test:runner:1.6.2`, `androidx.test.ext:junit:1.2.1`).

---

## 4. Glue / Non-Owned File Requests (for Integrator)

No edits to non-owned files are required for `W5-E2E-MOBILE` to compile or run:
- `crates/basepass-ffi/tests/e2e_mobile_ffi.rs` is automatically discovered by Cargo as an integration test target (`cargo test -p basepass-ffi --test e2e_mobile_ffi`).
- `platforms/apple/Tests/BasePassUnitTests/**` and `platforms/apple/Tests/BasePassUITests/**` are already wired into `BasePassUnitTests` and `BasePassUITests` targets in `platforms/apple/project.yml`.
- `platforms/android/app/src/test/**` and `platforms/android/app/src/androidTest/**` are standard Android Gradle source sets in `platforms/android/app/build.gradle.kts`.

**Integrator verification commands (per Section 11):**
- Rust (Machine `333`):
  ```bash
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
    cargo test -p basepass-ffi --test ffi_facade --test e2e_mobile_ffi
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
    cargo clippy -p basepass-ffi --all-targets -- -D warnings
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
    cargo fmt --all -- --check
  ```
- Apple (Machine `333` with `Xcode 26.0` + `XcodeGen 2.46.0` after `build-xcframework.sh --profile debug` & `generate-project.sh`):
  ```bash
  xcodebuild -project platforms/apple/BasePass.xcodeproj -scheme BasePassApp \
    -destination 'platform=iOS Simulator,name=iPhone 16' CODE_SIGNING_ALLOWED=NO \
    -only-testing:BasePassUnitTests test
  ```
  *(And `-only-testing:BasePassUITests` on an available iOS Simulator destination.)*
- Android (CI / runner with Android SDK + NDK + `cargo-ndk` + API 26/34 emulator; NOT runnable on Machine `333` due to missing Android NDK / `cargo-ndk`):
  ```bash
  bash platforms/android/scripts/build-rust-android.sh
  cd platforms/android && ./gradlew testDebugUnitTest connectedDebugAndroidTest
  ```

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Source
- **BasePass Rust crates (head `6132bc0`):**
  - `crates/basepass-ffi/{Cargo.toml,uniffi.toml,src/{lib,vault,types,callbacks,keychain,config,error,adapters,passkey,android_jni}.rs,tests/ffi_facade.rs}`
  - `crates/basepass-platform/src/{keychain/mod.rs,unlock/controller.rs}`
  - `crates/basepass-store/src/{lib.rs,traits.rs}`
  - `crates/basepass-core/src/{item/{mod,types}.rs,totp/mod.rs,passkey/mod.rs}`
- **Private Base checkout (`/Users/sky/Develop/BaseDatum/privatebase`, read-only `f51b6f8f`):**
  - `crates/sync-engine/src/app_lock/{passkey_gate.rs,passkey_gate_wire.rs}`
  - `crates/sync-engine/tests/passkey_prf_gate/fixtures.rs`
  - `crates/encrypted-sqlite/src/keychain_sharing.rs`
  - `crates/device-keys/src/kdf_profile.rs`
  - `sdks/swift/Sources/PrivateBase/{AppleBiometricProvider.swift,KeychainSharing.swift}`
  - `sdks/kotlin/android/{build.gradle.kts,src/main/kotlin/io/privatebase/AndroidBiometricProvider.kt,src/androidTest/kotlin/io/privatebase/conformance/AndroidConformanceTest.kt}`
- **Registry crate source (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`):**
  - `uniffi_bindgen-0.31.0/src/bindings/kotlin/{gen_kotlin/{mod.rs,enum_.rs},templates/{ObjectTemplate.kt,ErrorTemplate.kt}}` (verified `FfiError` -> `FfiException`, `FfiVaultHandle.openMobile`, `shutdown()` rename, `ULong`/`UInt` mappings).
- **Read-only generated tokens & sibling Wave 5 platform sources:**
  - `platforms/apple/BasePassTokens/{BasePassTokens.swift,Package.swift}`
  - `platforms/apple/{project.yml,BasePassShared/{BasePassModels.swift,BasePassAppGroup.swift,CredentialServiceMapper.swift}}`
  - `platforms/android/tokens/BasePassTokens.kt`
  - `platforms/android/app/{build.gradle.kts,src/main/AndroidManifest.xml,src/main/res/xml/{data_extraction_rules.xml,full_backup_content.xml},src/main/kotlin/io/basepass/ffi/AndroidKeystoreInit.kt,src/main/kotlin/app/basepass/android/{MainActivity.kt,vault/{BasePassVaultGateway.kt,FfiVaultGateway.kt,AutofillDomainResolver.kt,BackupExclusionPolicy.kt}}}`

### Assumed / Not Executed in This NO-COMPILE Lane
- No compiler, linker, XcodeGen, `xcodebuild`, Gradle, or simulator/emulator was invoked in this lane (per NO-COMPILE rule).
- On Machine `333`, Android NDK, `cargo-ndk`, and Android API 26/34 emulators are absent; `AutofillAndPolicyUnitTest.kt` and `BasePassInstrumentedE2ETest.kt` are source-written for Android CI / NDK-equipped hosts.
- `BasePassMobileUITests.swift` uses general accessibility queries (`windows`, `secureTextFields`, `searchFields`, `buttons`, `staticTexts`) rather than hardcoding unverified private accessibility identifiers from `BasePassApp` SwiftUI views, ensuring resilience across `W5-APPLE`'s view hierarchy.

---

## 6. Tests Written

| Test File & Test Name | Target / Runner | Invariants Asserted |
|---|---|---|
| `crates/basepass-ffi/tests/e2e_mobile_ffi.rs::mobile_master_password_19mib_biometric_and_lock_lifecycle` | Rust host (Machine `333` + CI) | Empty `open_mobile` path rejected; `19 MiB` (`19_456 KiB`, `t=4`, `p=1`) Argon2id cost verified; unavailable biometric fails with `Platform`; lock fails closed (`FfiError::Locked`) across lookup/reveal/TOTP/passkeys; empty & wrong passwords rejected; denied/short-unseal/approved biometric unlock; `close().await` drops handle and leaves vault locked |
| `crates/basepass-ffi/tests/e2e_mobile_ffi.rs::mobile_passkey_prf_enroll_unlock_e2006_and_e2007` | Rust host (Machine `333` + CI) | M22 `E2007` sole-factor passkey PRF refusal; unsupported-PRF `Platform` error; M22 `E2006` mismatched & all-zero PRF rejection; invalid `gate_id` rejection; reproducible 2-ceremony `UV=required` enroll; wrong RP ID / cancelled / missing PRF / wrong cred ID unlock refusals; valid PRF unlock |
| `crates/basepass-ffi/tests/e2e_mobile_ffi.rs::mobile_uri_lookup_reveal_redaction_and_totp_vectors` | Rust host (Machine `333` + CI) | eTLD+1 subdomain matching (`co.uk`); trashed-item exclusion; RFC 6238 SHA-1 & SHA-256 vectors (`t=59`, `t=1_111_111_109`); `ApiCredential` reveal; `Debug` `[REDACTED]` checks on `FfiCredentialSecret` & `FfiTotpCode`; invalid UUID `NotFound` |
| `crates/basepass-ffi/tests/e2e_mobile_ffi.rs::mobile_passkeys_pq_and_classical_with_monotone_sign_count` | Rust host (Machine `333` + CI) | PQ `ML-DSA-65 (-49)` & `ML-DSA-44 (-48)` + classical `ES256 (-7)` creation; cryptographic signature verification (`StoredPasskey::verify_assertion`); monotone `sign_count` (`1 -> 2 -> 3`); PSL, origin mismatch, empty challenge, >64B `user_id`, and unknown credential rejections |
| `crates/basepass-ffi/tests/e2e_mobile_ffi.rs::mobile_keychain_platform_store_and_client_config_invariants` | Rust host (Machine `333` + CI) | Public-only `FfiClientConfig` (`pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, zero secret keys); `resolve_client_config` JWKS derivation; invalid/unexpanded `$(...)` Apple access group rejections; `#[cfg(target_vendor = "apple")]` vs non-Apple Keychain sharing & role conflict check; `ForeignPlatformKeyStore` round-trip & `os_backup_eligible() == false` |
| `platforms/apple/Tests/BasePassUnitTests/BasePassSharedTests.swift` (7 tests) | iOS / macOS Simulator (`xcodebuild test` on Machine `333`) | `BasePassAppGroupConfig` constants, `$(...)` rejection, traversal-safe DB URL; `CredentialServiceMapper` normalization & unsafe-scheme rejection; `BasePassTokens` 4-palette Faience parity & `44pt` touch target; `RevealedCredential`/`GeneratedTotp` redaction; `BasePassVaultClient` lock/unlock/lookup/reveal/TOTP/PQ passkey lifecycle |
| `platforms/apple/Tests/BasePassUnitTests/BasePassCredentialProviderTests.swift` (4 tests) | iOS / macOS Simulator (`xcodebuild test` on Machine `333`) | `ASCredentialServiceIdentifier` password & TOTP AutoFill flow; locked-extension fail-closed gating across all 5 methods; PQ `ML-DSA-65` preference + `ES256` fallback; lookalike-domain isolation |
| `platforms/apple/Tests/BasePassUITests/BasePassMobileUITests.swift` (4 tests) | iOS / macOS Simulator (`xcodebuild test` on Machine `333`) | Launch foreground & root window; background privacy shield & clean resume; secure password field non-disclosure & search input; Dynamic Type `AccessibilityExtraLarge` (~2.0x) labels & non-zero hit frames |
| `platforms/android/app/src/test/kotlin/app/basepass/android/AutofillAndPolicyUnitTest.kt` (6 tests) | Android JVM unit tests (`./gradlew testDebugUnitTest`; NOT RUN on Machine `333` — requires Android SDK/NDK) | `AutofillDomainResolver` trusted browser allowlist & spoofed `webDomain` defense; `BackupExclusionPolicy` sensitive file coverage; `BasePassTokens` Faience ARGB parity; `RevealedCredential`/`GeneratedTotp` `toString()` redaction; `BasePassVaultGateway` lock/unlock/lookup/reveal/TOTP/PQ passkey contract |
| `platforms/android/app/src/androidTest/kotlin/app/basepass/android/BasePassInstrumentedE2ETest.kt` (5 tests) | Android API 26 / API 34+ emulator (`connectedDebugAndroidTest`; NOT RUN on Machine `333` — no NDK/emulator) | `AndroidKeystoreInit.init` JNI init; `allowBackup == false` + XML backup exclusion rules; `BasePassAutofillService` (`BIND_AUTOFILL_SERVICE`) & `BasePassCredentialProviderService` (`BIND_CREDENTIAL_PROVIDER_SERVICE`); `MainActivity` `FLAG_SECURE`; live `FfiVaultGateway` 19 MiB unlock + PQ `ML-DSA-65` & `ES256` passkey E2E + `shutdown()` |

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Tested
- **Stored WebAuthn passkeys (PQ-preferred):** `ML-DSA-65` (IANA COSE `-49`) and `ML-DSA-44` (IANA COSE `-48`) via `basepass-core`'s default `pq-passkeys` feature — tested end-to-end with key generation, CBOR attestation, assertion signing, and full cryptographic `StoredPasskey::verify_assertion` verification in `e2e_mobile_ffi.rs` as well as preference assertions in Apple and Android tests.
- **At-rest encryption & KDF (Grover-safe 256-bit):** `XChaCha20-Poly1305` / `AES-256-GCM-SIV` encrypted SQLite via `basepass-store` / Private Base, `BLAKE3`, and `Argon2id` (`KdfProfile::MobileLowMemory`: `19_456 KiB`, `t=4`, `p=1`).
- **Underlying Private Base transport/sync:** Hybrid X-Wing (`X25519 + ML-KEM-768`) and `ML-DSA-65 + Ed25519` composite signatures inherited from Private Base `f51b6f8f` (no downgrade anywhere).

### Still Classical (Approved External Standard / OS Hardware Exceptions)

| Classical Primitive | Where Touched in Tests | Reason / External Constraint |
|---|---|---|
| `ES256` (ECDSA P-256, COSE `-7`) | `e2e_mobile_ffi.rs`, `BasePassCredentialProviderTests.swift`, `AutofillAndPolicyUnitTest.kt`, `BasePassInstrumentedE2ETest.kt` | Fallback when an external W3C WebAuthn Relying Party does not advertise ML-DSA (`-49`/`-48`). |
| `HMAC-SHA1` / `HMAC-SHA256` TOTP | `e2e_mobile_ffi.rs` (RFC 6238 Appendix B vectors) | External RFC 6238 / RFC 4226 OTP specification mandated by third-party relying parties. |
| `SHA-256` (`clientDataHash` / mock PRF hash) | `e2e_mobile_ffi.rs` (`RustCryptoSha2::sha256`) | Mandatory W3C WebAuthn Level 3 `clientDataHash` (256-bit Grover-safe 128-bit collision resistance); mock PRF derivation in test double only. |
| Apple Secure Enclave / Data Protection Keychain & `ASAuthorization` | `BasePassSharedTests.swift`, `BasePassCredentialProviderTests.swift`, `e2e_mobile_ffi.rs` | OS hardware security module & Apple Credential Provider framework; wraps BasePass's 256-bit local key material as defense-in-depth. |
| Android `AndroidKeyStore` (`AES-256-GCM` + `BiometricPrompt`) & `CredentialProviderService` | `BasePassInstrumentedE2ETest.kt` | Android OS hardware keystore & API 34+ Credential Manager framework; wraps BasePass's 256-bit local key material as defense-in-depth. |

---

## 8. Open Questions / Risks

1. **Android test execution deferred to NDK-equipped host / CI:** Machine `333` lacks Android NDK (`aarch64-linux-android-clang`), `cargo-ndk`, and Android API 26/34 emulators. While all Kotlin imports, DTO constructors, UniFFI `FfiException` / `shutdown()` names, manifest service actions, and Gradle dependencies were verified directly against `W5-ANDROID` sources and `uniffi_bindgen-0.31.0`, `AutofillAndPolicyUnitTest.kt` and `BasePassInstrumentedE2ETest.kt` have not yet been compiled by `kotlinc`/AGP.
2. **Apple `BasePassMobileUITests.swift` simulator determinism:** `testBackgroundTransitionActivatesPrivacyShieldAndResumesCleanly` presses `.home` on iOS simulators; on heavily loaded CI simulators, `wait(for: .runningBackground, timeout: 10)` may occasionally transition straight to `.runningBackgroundSuspended` (already handled via logical OR). Once `W5-APPLE` finishes `BasePassApp` SwiftUI views, optional concrete accessibility identifiers (e.g. `basepass.privacyShield`, `basepass.unlockPasswordField`) can tighten UI assertions further without altering the existing tests.
3. **Process-wide `OnceLock` for Apple Keychain sharing in `e2e_mobile_ffi.rs`:** `configure_apple_keychain_sharing` sets an irreversible process-wide `OnceLock` inside `encrypted-sqlite` on `target_vendor = "apple"`. All valid-config assertions are isolated to a single test (`mobile_keychain_platform_store_and_client_config_invariants`) and all vault-opening tests use `QuickstartKeystore::InMemoryTest`, preventing any cross-test interference or macOS Login Keychain prompts.
