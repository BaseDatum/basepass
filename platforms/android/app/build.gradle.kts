// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Arxiph Android application module (`com.arxiph.android`, Kotlin namespace `com.basedatum.arxiph`).
//
// Packages:
//   - UniFFI 0.31 Kotlin bindings (`target/bindings/kotlin/com/basedatum/arxiph/ffi/arxiph_ffi.kt`)
//     staged with the mozilla/uniffi-rs#2939 u16 checksum mask workaround
//   - Read-only generated Faience design tokens (`platforms/android/tokens/ArxiphTokens.kt`)
//   - Native Android shared libraries (`target/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libarxiph_ffi.so`)
//     built by `platforms/android/scripts/build-rust-android.sh`
//   - JNA Android AAR (`net.java.dev.jna:jna:5.17.0@aar`) providing `libjnidispatch.so`
//
// Uses AGP 9.0.1 built-in Kotlin support (requires Gradle >= 9.1.0 and JDK 17+).

import java.io.File
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.JavaVersion
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
}

fun readWorkspaceCargoVersion(): String {
    val cargoToml = layout.projectDirectory.file("../../../Cargo.toml").asFile
    if (cargoToml.isFile) {
        val match = Regex("""(?m)^version\s*=\s*"([^"]+)"""").find(cargoToml.readText())
        if (match != null) {
            return match.groupValues[1]
        }
    }
    return "0.1.0"
}

val appVersionName = providers.gradleProperty("arxiphVersion").orElse(readWorkspaceCargoVersion()).get()
val appVersionCode = providers.gradleProperty("arxiphVersionCode").orElse("1").get().toInt()

val jnaVersion = providers.gradleProperty("jnaVersion").orElse("5.17.0").get()
val coroutinesVersion = providers.gradleProperty("coroutinesVersion").orElse("1.10.2").get()
val credentialsVersion = providers.gradleProperty("credentialsVersion").orElse("1.5.0").get()
val workVersion = providers.gradleProperty("workVersion").orElse("2.10.0").get()
val startupVersion = providers.gradleProperty("startupVersion").orElse("1.2.0").get()
val blockstoreVersion = providers.gradleProperty("blockstoreVersion").orElse("16.4.0").get()
val coreKtxVersion = providers.gradleProperty("coreKtxVersion").orElse("1.15.0").get()
val appcompatVersion = providers.gradleProperty("appcompatVersion").orElse("1.7.0").get()
val junitVersion = providers.gradleProperty("junitVersion").orElse("4.13.2").get()
val robolectricVersion = providers.gradleProperty("robolectricVersion").orElse("4.14.1").get()
val androidTestCoreVersion = providers.gradleProperty("androidTestCoreVersion").orElse("1.6.1").get()
val androidTestRunnerVersion = providers.gradleProperty("androidTestRunnerVersion").orElse("1.6.2").get()
val androidTestExtJunitVersion = providers.gradleProperty("androidTestExtJunitVersion").orElse("1.2.1").get()
val cameraxVersion = providers.gradleProperty("cameraxVersion").orElse("1.4.2").get()
val mlkitBarcodeVersion = providers.gradleProperty("mlkitBarcodeVersion").orElse("17.3.0").get()

val defaultAndroidAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

fun resolveCargoTargetDir(): File {
    val envTarget = providers.environmentVariable("CARGO_TARGET_DIR").orNull
    return if (!envTarget.isNullOrBlank()) {
        File(envTarget).canonicalFile
    } else {
        layout.projectDirectory.dir("../../../target").asFile.canonicalFile
    }
}

fun resolveBindingsDir(): File {
    val override = providers.gradleProperty("arxiph.bindingsDir").orNull
        ?: providers.gradleProperty("arxiphBindingsDir").orNull
        ?: providers.environmentVariable("ARXIPH_BINDINGS_DIR").orNull
    return if (!override.isNullOrBlank()) {
        File(override).canonicalFile
    } else {
        resolveCargoTargetDir().resolve("bindings/kotlin").canonicalFile
    }
}

fun resolveAndroidJniLibsDir(): File {
    val override = providers.gradleProperty("arxiph.androidJniLibsDir").orNull
        ?: providers.gradleProperty("arxiphAndroidJniLibsDir").orNull
        ?: providers.environmentVariable("ARXIPH_ANDROID_JNILIBS_DIR").orNull
    return if (!override.isNullOrBlank()) {
        File(override).canonicalFile
    } else {
        resolveCargoTargetDir().resolve("android/jniLibs").canonicalFile
    }
}

fun resolveConfiguredAbis(): List<String> {
    val raw = providers.gradleProperty("arxiph.androidAbis").orNull
        ?: providers.gradleProperty("arxiphAndroidAbis").orNull
        ?: providers.environmentVariable("ARXIPH_ANDROID_ABIS").orNull
    if (raw.isNullOrBlank()) {
        return defaultAndroidAbis
    }
    val parsed = raw.split(",")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    if (parsed.isEmpty()) {
        return defaultAndroidAbis
    }
    val unknown = parsed.filterNot { it in defaultAndroidAbis }
    if (unknown.isNotEmpty()) {
        throw GradleException(
            "Unsupported Android ABI(s) in arxiphAndroidAbis: $unknown (supported: $defaultAndroidAbis)"
        )
    }
    return parsed
}

val resolvedBindingsDir = resolveBindingsDir()
val resolvedBindingsFile = File(resolvedBindingsDir, "com/basedatum/arxiph/ffi/arxiph_ffi.kt")
val resolvedJniLibsDir = resolveAndroidJniLibsDir()
val configuredAbis = resolveConfiguredAbis()
val requireAllAbisFlag = (
    providers.gradleProperty("arxiph.requireAllAbis").orNull
        ?: providers.gradleProperty("arxiphRequireAllAbis").orNull
        ?: providers.environmentVariable("ARXIPH_REQUIRE_ALL_ABIS").orNull
        ?: "false"
    ).equals("true", ignoreCase = true)
val allowMissingJniLibsFlag = (
    providers.gradleProperty("arxiph.allowMissingJniLibs").orNull
        ?: providers.gradleProperty("arxiphAllowMissingJniLibs").orNull
        ?: providers.environmentVariable("ARXIPH_ALLOW_MISSING_JNILIBS").orNull
        ?: "false"
    ).equals("true", ignoreCase = true)

abstract class StageArxiphKotlinBindingsTask : DefaultTask() {
    @get:Input
    abstract val bindingsFilePath: Property<String>

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val bindingsInputFile: RegularFileProperty

    @get:Input
    abstract val checksumMaskWorkaround: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun stage() {
        val srcBindings = File(bindingsFilePath.get())
        if (!srcBindings.isFile || srcBindings.length() == 0L) {
            throw GradleException(
                "Missing or empty generated Kotlin bindings at ${srcBindings.absolutePath}. " +
                    "Run `bash platforms/android/scripts/build-rust-android.sh --bindings-only` first."
            )
        }

        val outRoot = outputDir.get().asFile
        outRoot.deleteRecursively()
        outRoot.mkdirs()

        // UniFFI 0.31 u16 checksum mask workaround (mozilla/uniffi-rs#2939, fixed in #2935)
        // prevents aarch64 ABI upper-16-bit register noise from causing false checksum mismatches.
        val rawText = srcBindings.readText(Charsets.UTF_8)
        val patchedText = rawText.replace(
            Regex("""if \(lib\.(uniffi_[A-Za-z0-9_]+_checksum_[A-Za-z0-9_]+)\(\) != (\d+)\)"""),
            "if ((lib.$1() and 0xFFFF) != $2)",
        )
        val destBindings = File(outRoot, "com/basedatum/arxiph/ffi/arxiph_ffi.kt")
        destBindings.parentFile.mkdirs()
        destBindings.writeText(patchedText, Charsets.UTF_8)
    }
}

abstract class StageArxiphJniLibsTask : DefaultTask() {
    @get:Input
    abstract val jniLibsRootPath: Property<String>

    @get:Input
    abstract val supportedAbis: ListProperty<String>

    @get:Input
    abstract val requireAllAbis: Property<Boolean>

    @get:Input
    abstract val allowMissingJniLibs: Property<Boolean>

    @get:InputFiles
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val existingLibraries: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun stage() {
        val srcRoot = File(jniLibsRootPath.get())
        val outRoot = outputDir.get().asFile
        outRoot.deleteRecursively()
        outRoot.mkdirs()

        val abis = supportedAbis.get()
        val missing = mutableListOf<String>()
        var stagedCount = 0

        for (abi in abis) {
            val srcLib = File(srcRoot, "$abi/libarxiph_ffi.so")
            if (srcLib.isFile && srcLib.length() > 0L) {
                val destLib = File(outRoot, "$abi/libarxiph_ffi.so")
                destLib.parentFile.mkdirs()
                srcLib.copyTo(destLib, overwrite = true)
                stagedCount += 1
            } else {
                missing.add(abi)
            }
        }

        if (requireAllAbis.get() && missing.isNotEmpty()) {
            throw GradleException(
                "Missing Android native library libarxiph_ffi.so for ABI(s) $missing under " +
                    "${srcRoot.absolutePath}. Run `bash platforms/android/scripts/build-rust-android.sh` first."
            )
        }

        if (stagedCount == 0 && !allowMissingJniLibs.get()) {
            throw GradleException(
                "No Android libarxiph_ffi.so libraries found under ${srcRoot.absolutePath} " +
                    "for ABIs $abis. Run `bash platforms/android/scripts/build-rust-android.sh` first " +
                    "(or pass `-Parxiph.allowMissingJniLibs=true` for pure JVM unit test runs)."
            )
        }
    }
}

android {
    namespace = "com.basedatum.arxiph"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.arxiph.android"
        minSdk = 26
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters.addAll(configuredAbis)
        }
    }

    // Read-only Faience design tokens (`platforms/android/tokens/ArxiphTokens.kt`).
    // Never copy or modify `ArxiphTokens.kt` — import `com.basedatum.arxiph.tokens.ArxiphTokens`.
    sourceSets {
        getByName("main") {
            kotlin.srcDir(layout.projectDirectory.dir("../tokens"))
        }
    }

    // Release signing stays an explicit environment-variable placeholder in Wave 7
    // (distribution and store submission are out of scope; never commit real keystores).
    signingConfigs {
        create("releasePlaceholder") {
            val keystorePath = providers.environmentVariable("ARXIPH_ANDROID_KEYSTORE_PATH").orNull
            if (!keystorePath.isNullOrBlank()) {
                storeFile = file(keystorePath)
                storePassword = providers.environmentVariable("ARXIPH_ANDROID_KEYSTORE_PASSWORD").orNull
                keyAlias = providers.environmentVariable("ARXIPH_ANDROID_KEY_ALIAS").orNull
                keyPassword = providers.environmentVariable("ARXIPH_ANDROID_KEY_PASSWORD").orNull
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            val releaseKeystore = providers.environmentVariable("ARXIPH_ANDROID_KEYSTORE_PATH").orNull
            if (!releaseKeystore.isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("releasePlaceholder")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests {
            isReturnDefaultValues = true
            isIncludeAndroidResources = true
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/LICENSE*",
                "/META-INF/NOTICE*",
            )
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

androidComponents.onVariants { variant ->
    val variantCap = variant.name.replaceFirstChar { it.uppercaseChar() }

    val stageBindings = tasks.register<StageArxiphKotlinBindingsTask>(
        "stageArxiphKotlinBindings$variantCap"
    ) {
        group = "build"
        description = "Stage UniFFI 0.31 Kotlin bindings (com.basedatum.arxiph.ffi) with u16 checksum mask for ${variant.name}."
        bindingsFilePath.set(resolvedBindingsFile.absolutePath)
        if (resolvedBindingsFile.isFile) {
            bindingsInputFile.set(resolvedBindingsFile)
        }
        checksumMaskWorkaround.set("uniffi-2939")
    }
    variant.sources.kotlin?.addGeneratedSourceDirectory(
        stageBindings,
        StageArxiphKotlinBindingsTask::outputDir,
    )

    val stageJniLibs = tasks.register<StageArxiphJniLibsTask>(
        "stageArxiphJniLibs$variantCap"
    ) {
        group = "build"
        description = "Stage Android jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libarxiph_ffi.so for ${variant.name}."
        jniLibsRootPath.set(resolvedJniLibsDir.absolutePath)
        supportedAbis.set(configuredAbis)
        requireAllAbis.set(requireAllAbisFlag)
        allowMissingJniLibs.set(allowMissingJniLibsFlag)
        for (abi in configuredAbis) {
            val lib = File(resolvedJniLibsDir, "$abi/libarxiph_ffi.so")
            if (lib.isFile) {
                existingLibraries.from(lib)
            }
        }
    }
    variant.sources.jniLibs?.addGeneratedSourceDirectory(
        stageJniLibs,
        StageArxiphJniLibsTask::outputDir,
    )
}

dependencies {
    // JNA Android AAR providing libjnidispatch.so for UniFFI 0.31 bindings.
    implementation("net.java.dev.jna:jna:$jnaVersion@aar")

    // Kotlin coroutines bridging UniFFI async_runtime = "tokio" suspend methods.
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:$coroutinesVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:$coroutinesVersion")

    // AndroidX Credential Manager client & API 34+ CredentialProviderService.
    implementation("androidx.credentials:credentials:$credentialsVersion")
    implementation("androidx.credentials:credentials-play-services-auth:$credentialsVersion")

    // Background work scheduling & AndroidX Startup support.
    implementation("androidx.work:work-runtime-ktx:$workVersion")
    implementation("androidx.startup:startup-runtime:$startupVersion")

    // End-to-end encrypted platform recovery key store (graceful fallback on de-Googled devices).
    implementation("com.google.android.gms:play-services-auth-blockstore:$blockstoreVersion")

    // Minimal AndroidX host UI primitives (standard framework BiometricPrompt used directly).
    implementation("androidx.core:core-ktx:$coreKtxVersion")
    implementation("androidx.appcompat:appcompat:$appcompatVersion")

    // Camera invite scanner: CameraX preview/analysis + bundled ML Kit QR decoder (on-device).
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")
    implementation("com.google.mlkit:barcode-scanning:$mlkitBarcodeVersion")

    // Unit & AndroidX instrumented test dependencies (consumed by W5-E2E-MOBILE & W6-CI-MATRIX).
    testImplementation("junit:junit:$junitVersion")
    testImplementation("org.robolectric:robolectric:$robolectricVersion")
    testImplementation("androidx.test:core:$androidTestCoreVersion")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:$coroutinesVersion")

    androidTestImplementation("androidx.test:core:$androidTestCoreVersion")
    androidTestImplementation("androidx.test:runner:$androidTestRunnerVersion")
    androidTestImplementation("androidx.test.ext:junit:$androidTestExtJunitVersion")
    androidTestImplementation("junit:junit:$junitVersion")
    androidTestImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:$coroutinesVersion")
}
