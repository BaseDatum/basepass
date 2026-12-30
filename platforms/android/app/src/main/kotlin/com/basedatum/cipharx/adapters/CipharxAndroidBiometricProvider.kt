// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.adapters

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.basedatum.cipharx.ffi.FfiBiometricProvider
import com.basedatum.cipharx.ffi.FfiException
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Native Android [FfiBiometricProvider] backed by `AndroidKeyStore` 256-bit `AES/GCM/NoPadding`
 * keys (`setInvalidatedByBiometricEnrollment(true)`) and framework `BiometricPrompt` (API 28+)
 * `CryptoObject` authentication.
 *
 * Uses standard Android framework APIs with zero extra Gradle dependencies, never logs secrets,
 * and scrubs temporary plaintext buffers on failure.
 */
class CipharxAndroidBiometricProvider @JvmOverloads constructor(
    context: Context,
    private val keyAliasPrefix: String = "com.basedatum.cipharx.biometric.",
    private val callbackExecutor: Executor? = null,
) : FfiBiometricProvider {

    // Preserve the caller's Activity/FragmentActivity context for BiometricPrompt.Builder
    // (Android requires a UI Activity window token to host the biometric prompt; stripping to
    // applicationContext causes BiometricPrompt to fail on real devices; G08).
    private val promptContext: Context = context
    private val appContext: Context = context.applicationContext ?: context

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_TAG_BITS = 128
        const val EXPECTED_SECRET_BYTES = 32
        const val BLOB_VERSION: Byte = 0x01
        val BLOB_MAGIC: ByteArray = byteArrayOf(0x42, 0x50, 0x41, 0x42) // "BPAB"
        const val AAD_PREFIX = "cipharx.v1.android-bio:"
    }

    override fun isAvailable(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return Api29BiometricManagerHelper.canAuthenticateStrong(appContext)
        }
        return appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
    }

    override fun sealSecret(
        label: String,
        prompt: String,
        secret: ByteArray,
    ): ByteArray {
        if (label.isBlank()) {
            throw FfiException.Platform("biometric slot label must not be empty")
        }
        if (secret.size != EXPECTED_SECRET_BYTES) {
            throw FfiException.Platform("biometric unlock secret must be exactly 32 bytes")
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw FfiException.Platform("Android BiometricPrompt requires API 28 or higher")
        }
        if (!isAvailable()) {
            throw FfiException.Platform("strong biometrics are unavailable or not enrolled")
        }

        val alias = keyAlias(label)
        deleteKeyAlias(alias)
        val secretKey = try {
            generateBiometricKey(alias)
        } catch (t: Throwable) {
            deleteKeyAlias(alias)
            throw FfiException.Platform("failed to generate AndroidKeyStore biometric key: ${t.message}")
        }

        val cipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }
        } catch (t: Throwable) {
            deleteKeyAlias(alias)
            throw FfiException.Platform("failed to initialize AES-GCM cipher for sealing: ${t.message}")
        }

        val authedCipher = authenticateCipher(cipher, prompt)
        return try {
            authedCipher.updateAAD(slotAad(label))
            val ciphertext = authedCipher.doFinal(secret)
            val iv = authedCipher.iv
            if (iv == null || iv.isEmpty() || iv.size > 255) {
                throw FfiException.Platform("AndroidKeyStore cipher produced invalid GCM IV length")
            }
            val framed = ByteArray(4 + 1 + 1 + iv.size + ciphertext.size)
            System.arraycopy(BLOB_MAGIC, 0, framed, 0, 4)
            framed[4] = BLOB_VERSION
            framed[5] = iv.size.toByte()
            System.arraycopy(iv, 0, framed, 6, iv.size)
            System.arraycopy(ciphertext, 0, framed, 6 + iv.size, ciphertext.size)
            framed
        } catch (e: FfiException) {
            deleteKeyAlias(alias)
            throw e
        } catch (t: Throwable) {
            deleteKeyAlias(alias)
            throw FfiException.InvalidCredentials("failed to seal biometric secret: ${t.message}")
        }
    }

    override fun unsealSecret(
        label: String,
        prompt: String,
        sealed: ByteArray,
    ): ByteArray {
        if (label.isBlank()) {
            throw FfiException.Platform("biometric slot label must not be empty")
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw FfiException.Platform("Android BiometricPrompt requires API 28 or higher")
        }
        if (!isAvailable()) {
            throw FfiException.Platform("strong biometrics are unavailable or not enrolled")
        }
        if (sealed.size < 6 + 12 + 16 ||
            sealed[0] != BLOB_MAGIC[0] ||
            sealed[1] != BLOB_MAGIC[1] ||
            sealed[2] != BLOB_MAGIC[2] ||
            sealed[3] != BLOB_MAGIC[3] ||
            sealed[4] != BLOB_VERSION
        ) {
            throw FfiException.InvalidCredentials("invalid Android biometric sealed blob framing")
        }

        val ivLen = sealed[5].toInt() and 0xFF
        if (ivLen == 0 || sealed.size <= 6 + ivLen) {
            throw FfiException.InvalidCredentials("truncated Android biometric sealed blob")
        }
        val iv = sealed.copyOfRange(6, 6 + ivLen)
        val ciphertext = sealed.copyOfRange(6 + ivLen, sealed.size)

        val alias = keyAlias(label)
        val secretKey = loadBiometricKey(alias)
            ?: throw FfiException.InvalidCredentials("AndroidKeyStore biometric key missing or invalidated")

        val cipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteKeyAlias(alias)
            throw FfiException.InvalidCredentials(
                "AndroidKeyStore biometric key permanently invalidated after biometric enrollment change",
            )
        } catch (t: Throwable) {
            throw FfiException.InvalidCredentials("failed to initialize AES-GCM cipher for unsealing: ${t.message}")
        }

        val authedCipher = authenticateCipher(cipher, prompt)
        return try {
            authedCipher.updateAAD(slotAad(label))
            val plaintext = authedCipher.doFinal(ciphertext)
            if (plaintext.size != EXPECTED_SECRET_BYTES) {
                plaintext.fill(0)
                throw FfiException.InvalidCredentials("unsealed biometric secret had unexpected length")
            }
            plaintext
        } catch (e: FfiException) {
            throw e
        } catch (_: AEADBadTagException) {
            throw FfiException.InvalidCredentials("AndroidKeyStore biometric GCM authentication tag mismatch")
        } catch (t: Throwable) {
            throw FfiException.InvalidCredentials("failed to unseal biometric secret: ${t.message}")
        }
    }

    override fun deleteSecret(label: String) {
        if (label.isBlank()) return
        deleteKeyAlias(keyAlias(label))
    }

    private fun keyAlias(label: String): String = "$keyAliasPrefix$label"

    private fun slotAad(label: String): ByteArray =
        (AAD_PREFIX + label).toByteArray(StandardCharsets.UTF_8)

    private fun generateBiometricKey(alias: String): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun loadBiometricKey(alias: String): SecretKey? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!keyStore.containsAlias(alias)) return null
        return keyStore.getKey(alias, null) as? SecretKey
    }

    private fun deleteKeyAlias(alias: String) {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        } catch (_: Throwable) {
            // Idempotent cleanup.
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun authenticateCipher(cipher: Cipher, prompt: String): Cipher =
        Api28BiometricPromptHelper.authenticateCipher(
            promptContext = promptContext,
            callbackExecutor = callbackExecutor,
            cipher = cipher,
            prompt = prompt,
        )

    @RequiresApi(Build.VERSION_CODES.Q)
    private object Api29BiometricManagerHelper {
        fun canAuthenticateStrong(context: Context): Boolean {
            val manager = context.getSystemService(BiometricManager::class.java)
                ?: return false
            val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                manager.canAuthenticate()
            }
            return status == BiometricManager.BIOMETRIC_SUCCESS
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private object Api28BiometricPromptHelper {
        fun authenticateCipher(
            promptContext: Context,
            callbackExecutor: Executor?,
            cipher: Cipher,
            prompt: String,
        ): Cipher {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                throw FfiException.InvalidCredentials(
                    "biometric unlock must be invoked off the Android main UI thread",
                )
            }

            val future = CompletableFuture<Cipher>()
            val mainHandler = Handler(Looper.getMainLooper())
            val executor: Executor = callbackExecutor ?: promptContext.mainExecutor
            val cancellationSignal = CancellationSignal()
            val description = prompt.trim().ifEmpty { "Verify your identity to unlock CiphArx" }

            mainHandler.post {
                try {
                    val builder = BiometricPrompt.Builder(promptContext)
                        .setTitle("Unlock CiphArx")
                        .setDescription(description)
                        .setNegativeButton("Cancel", executor) { _, _ ->
                            future.completeExceptionally(
                                FfiException.InvalidCredentials("biometric authentication cancelled by user"),
                            )
                        }

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    }

                    val callback = object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val unlockedCipher = result.cryptoObject?.cipher
                            if (unlockedCipher != null) {
                                future.complete(unlockedCipher)
                            } else {
                                future.completeExceptionally(
                                    FfiException.InvalidCredentials("BiometricPrompt returned no CryptoObject cipher"),
                                )
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            val isUnavailable =
                                errorCode == BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS ||
                                    errorCode == BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT ||
                                    errorCode == BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE
                            val exception = if (isUnavailable) {
                                FfiException.Platform("Android BiometricPrompt unavailable ($errorCode): $errString")
                            } else {
                                FfiException.InvalidCredentials("Android BiometricPrompt error ($errorCode): $errString")
                            }
                            future.completeExceptionally(exception)
                        }
                    }

                    builder.build().authenticate(
                        BiometricPrompt.CryptoObject(cipher),
                        cancellationSignal,
                        executor,
                        callback,
                    )
                } catch (t: Throwable) {
                    future.completeExceptionally(
                        FfiException.InvalidCredentials("failed to present Android BiometricPrompt: ${t.message}"),
                    )
                }
            }

            return try {
                future.get()
            } catch (e: ExecutionException) {
                val cause = e.cause
                if (cause is FfiException) throw cause
                throw FfiException.InvalidCredentials(cause?.message ?: "biometric authentication failed")
            } catch (_: InterruptedException) {
                cancellationSignal.cancel()
                Thread.currentThread().interrupt()
                throw FfiException.InvalidCredentials("biometric authentication interrupted")
            }
        }
    }
}
