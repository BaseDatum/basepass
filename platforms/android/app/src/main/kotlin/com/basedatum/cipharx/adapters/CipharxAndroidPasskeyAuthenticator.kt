// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.adapters

import android.app.Activity
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.exceptions.NoCredentialException
import com.basedatum.cipharx.ffi.FfiException
import com.basedatum.cipharx.ffi.FfiPasskeyAuthenticator
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Android [FfiPasskeyAuthenticator] over `androidx.credentials.CredentialManager`.
 *
 * Bridges Private Base's M22 Passkey PRF unlock/enrollment ceremonies (`enroll_passkey_prf`,
 * `unlock_with_passkey_prf`) onto Android's native Credential Manager WebAuthn JSON APIs.
 * Dispatches UI ceremonies on the main Looper and awaits completion on a background thread.
 */
class CipharxAndroidPasskeyAuthenticator(
    private val activityProvider: () -> Activity?,
) : FfiPasskeyAuthenticator {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val directExecutor = Executor { runnable -> runnable.run() }

    private companion object {
        const val CEREMONY_TIMEOUT_SECS: Long = 300L
    }

    /**
     * Advertise PRF support on Android 9+ (API 28+) where Credential Manager supports passkeys;
     * Private Base's M22 double-ceremony reproducibility check verifies actual PRF output on the
     * chosen authenticator before enrolling the gate.
     */
    override fun supportsPrf(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P

    override fun createCredentialJson(requestJson: String): String {
        assertOffMainThread("Passkey registration cannot block the Android main UI thread")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw FfiException.Platform("Android passkeys require API 28 or higher")
        }
        val activity = resolveActivity()
        val latch = CountDownLatch(1)
        val outcome = AtomicReference<Result<String>?>(null)
        val cancellationSignal = CancellationSignal()

        mainHandler.post {
            try {
                val manager = CredentialManager.create(activity)
                val request = CreatePublicKeyCredentialRequest(requestJson = requestJson)
                manager.createCredentialAsync(
                    context = activity,
                    request = request,
                    cancellationSignal = cancellationSignal,
                    executor = directExecutor,
                    callback = object :
                        CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                        override fun onResult(result: CreateCredentialResponse) {
                            val response = result as? CreatePublicKeyCredentialResponse
                            if (response != null) {
                                outcome.compareAndSet(
                                    null,
                                    Result.success(response.registrationResponseJson),
                                )
                            } else {
                                outcome.compareAndSet(
                                    null,
                                    Result.failure(
                                        FfiException.Passkey("Unexpected credential creation response type"),
                                    ),
                                )
                            }
                            latch.countDown()
                        }

                        override fun onError(e: CreateCredentialException) {
                            outcome.compareAndSet(null, Result.failure(mapCreateError(e)))
                            latch.countDown()
                        }
                    },
                )
            } catch (t: Throwable) {
                outcome.compareAndSet(null, Result.failure(mapUnexpectedError(t)))
                latch.countDown()
            }
        }

        return awaitOutcome(latch, outcome, cancellationSignal)
    }

    override fun getAssertionJson(requestJson: String): String {
        assertOffMainThread("Passkey assertion cannot block the Android main UI thread")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw FfiException.Platform("Android passkeys require API 28 or higher")
        }
        val activity = resolveActivity()
        val latch = CountDownLatch(1)
        val outcome = AtomicReference<Result<String>?>(null)
        val cancellationSignal = CancellationSignal()

        mainHandler.post {
            try {
                val manager = CredentialManager.create(activity)
                val option = GetPublicKeyCredentialOption(requestJson = requestJson)
                val request = GetCredentialRequest(credentialOptions = listOf(option))
                manager.getCredentialAsync(
                    context = activity,
                    request = request,
                    cancellationSignal = cancellationSignal,
                    executor = directExecutor,
                    callback = object :
                        CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                        override fun onResult(result: GetCredentialResponse) {
                            val credential = result.credential as? PublicKeyCredential
                            if (credential != null) {
                                outcome.compareAndSet(
                                    null,
                                    Result.success(credential.authenticationResponseJson),
                                )
                            } else {
                                outcome.compareAndSet(
                                    null,
                                    Result.failure(
                                        FfiException.Passkey("Unexpected credential assertion response type"),
                                    ),
                                )
                            }
                            latch.countDown()
                        }

                        override fun onError(e: GetCredentialException) {
                            outcome.compareAndSet(null, Result.failure(mapGetError(e)))
                            latch.countDown()
                        }
                    },
                )
            } catch (t: Throwable) {
                outcome.compareAndSet(null, Result.failure(mapUnexpectedError(t)))
                latch.countDown()
            }
        }

        return awaitOutcome(latch, outcome, cancellationSignal)
    }

    private fun assertOffMainThread(message: String) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw FfiException.Passkey(message)
        }
    }

    private fun resolveActivity(): Activity =
        activityProvider()
            ?: throw FfiException.Passkey("No active Android Activity available for passkey ceremony")

    private fun awaitOutcome(
        latch: CountDownLatch,
        outcome: AtomicReference<Result<String>?>,
        cancellationSignal: CancellationSignal,
    ): String {
        val completed = try {
            latch.await(CEREMONY_TIMEOUT_SECS, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            cancellationSignal.cancel()
            Thread.currentThread().interrupt()
            throw FfiException.Passkey("Passkey ceremony cancelled by thread interruption")
        }
        if (!completed) {
            cancellationSignal.cancel()
            throw FfiException.Passkey("Passkey ceremony timed out")
        }
        val result = outcome.get()
            ?: throw FfiException.Passkey("Passkey ceremony completed without a result")
        return result.getOrElse { throw it }
    }

    private fun mapCreateError(err: CreateCredentialException): FfiException = when (err) {
        is CreateCredentialCancellationException ->
            FfiException.Passkey("Passkey registration cancelled by user")
        is CreateCredentialUnsupportedException,
        is CreateCredentialProviderConfigurationException,
        -> FfiException.Platform(err.errorMessage?.toString() ?: "Passkeys are not supported on this device")
        else ->
            FfiException.Passkey(err.errorMessage?.toString() ?: "Passkey registration failed")
    }

    private fun mapGetError(err: GetCredentialException): FfiException = when (err) {
        is GetCredentialCancellationException ->
            FfiException.Passkey("Passkey sign-in cancelled by user")
        is GetCredentialUnsupportedException,
        is GetCredentialProviderConfigurationException,
        -> FfiException.Platform(err.errorMessage?.toString() ?: "Passkeys are not supported on this device")
        is NoCredentialException ->
            FfiException.Passkey(err.errorMessage?.toString() ?: "No matching passkey found")
        else ->
            FfiException.Passkey(err.errorMessage?.toString() ?: "Passkey assertion failed")
    }

    private fun mapUnexpectedError(err: Throwable): FfiException = when (err) {
        is FfiException -> err
        is CreateCredentialException -> mapCreateError(err)
        is GetCredentialException -> mapGetError(err)
        else -> FfiException.Passkey(err.message ?: "Passkey ceremony failed")
    }
}
