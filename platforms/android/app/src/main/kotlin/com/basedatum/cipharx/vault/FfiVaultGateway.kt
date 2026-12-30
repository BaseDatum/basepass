// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.vault

import android.content.Context
import com.basedatum.cipharx.ffi.AndroidKeystoreInit
import com.basedatum.cipharx.ffi.FfiBiometricProvider
import com.basedatum.cipharx.ffi.FfiClientConfig
import com.basedatum.cipharx.ffi.FfiException
import com.basedatum.cipharx.ffi.FfiPasskeyAssertionRequest
import com.basedatum.cipharx.ffi.FfiPasskeyAssertionWithHashRequest
import com.basedatum.cipharx.ffi.FfiPasskeyAuthenticator
import com.basedatum.cipharx.ffi.FfiPasskeyCreateRequest
import com.basedatum.cipharx.ffi.FfiPasskeyCreateWithHashRequest
import com.basedatum.cipharx.ffi.FfiVaultHandle
import com.basedatum.cipharx.ffi.cipharxFfiVersion
import com.basedatum.cipharx.ffi.defaultClientConfig
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Concrete [CipharxVaultGateway] backed by UniFFI 0.31 [FfiVaultHandle].
 *
 * Keeps all FFI calls strictly off the Android main UI thread when suspending and delegates
 * mobile `19 MiB` Argon2id KDF, biometric unlock, Passkey PRF unlock, TOTP generation, and
 * PQ-preferred WebAuthn passkey operations directly to `crates/cipharx-ffi`.
 */
class FfiVaultGateway(
    private val handle: FfiVaultHandle,
) : CipharxVaultGateway {

    @Volatile
    private var closed: Boolean = false

    override fun isLocked(): Boolean = if (closed) true else handle.isLocked()

    override fun lock() {
        if (!closed) {
            handle.lock()
        }
    }

    override fun unlockWithPassword(password: String) {
        handle.unlockWithPassword(password)
    }

    /** Configure the vault's master password using `KdfTargetProfile::MobileLowMemory` (19 MiB). */
    fun configureMasterPasswordMobile(password: String) {
        handle.configureMasterPasswordMobile(password)
    }

    /** Enroll Android `BiometricPrompt` + `AndroidKeyStore` unlock on this vault. */
    fun configureBiometricMobile(
        currentPassword: String,
        prompt: String,
        provider: FfiBiometricProvider,
    ) {
        handle.configureBiometricMobile(currentPassword, prompt, provider)
    }

    /** Unlock the vault using Android `BiometricPrompt` + `AndroidKeyStore`. */
    fun unlockWithBiometric(
        prompt: String,
        provider: FfiBiometricProvider,
    ) {
        handle.unlockWithBiometric(prompt, provider)
    }

    /** Enroll a WebAuthn Passkey PRF unlock gate (enforcing M22 double-ceremony reproducibility). */
    fun enrollPasskeyPrf(
        gateId: String,
        displayName: String,
        rpId: String,
        authenticator: FfiPasskeyAuthenticator,
        currentPassword: String? = null,
    ) {
        handle.enrollPasskeyPrf(gateId, displayName, rpId, authenticator, currentPassword)
    }

    /** Unlock the vault with a previously enrolled WebAuthn Passkey PRF gate. */
    fun unlockWithPasskeyPrf(
        gateId: String,
        displayName: String,
        rpId: String,
        authenticator: FfiPasskeyAuthenticator,
    ) {
        handle.unlockWithPasskeyPrf(gateId, displayName, rpId, authenticator)
    }

    override suspend fun lookupForUri(uri: String): List<CredentialCandidate> =
        withContext(Dispatchers.IO) {
            handle.lookupForUri(uri).map { match ->
                CredentialCandidate(
                    itemId = match.itemId,
                    vaultId = match.vaultId,
                    title = match.title,
                    username = match.username,
                    primaryDomain = match.primaryDomain,
                    hasTotp = match.hasTotp,
                    hasPasskey = match.hasPasskey,
                )
            }
        }

    override suspend fun revealCredential(
        itemId: String,
        nowUnixSecs: Long,
    ): RevealedCredential = withContext(Dispatchers.IO) {
        val secret = handle.revealCredential(itemId, nowUnixSecs.coerceAtLeast(0L).toULong())
        RevealedCredential(
            itemId = secret.itemId,
            username = secret.username,
            password = secret.password,
            totpCode = secret.totpCode,
            totpRemainingSecs = secret.totpRemainingSecs?.toInt(),
        )
    }

    override suspend fun generateTotp(
        itemId: String,
        nowUnixSecs: Long,
    ): GeneratedTotp = withContext(Dispatchers.IO) {
        val totp = handle.generateTotp(itemId, nowUnixSecs.coerceAtLeast(0L).toULong())
        GeneratedTotp(
            code = totp.code,
            remainingSecs = totp.remainingSecs.toInt(),
            periodSecs = totp.periodSecs.toInt(),
        )
    }

    override suspend fun passkeyMakeCredential(
        req: PasskeyCreateInput,
        nowMs: Long,
    ): PasskeyCreateOutput = withContext(Dispatchers.IO) {
        val ffiRequest = FfiPasskeyCreateRequest(
            origin = req.origin,
            rpId = req.rpId,
            rpName = req.rpName,
            userId = req.userId,
            userName = req.userName,
            userDisplayName = req.userDisplayName,
            challenge = req.challenge,
            pubKeyCredParams = req.pubKeyCredParams,
            userVerificationRequired = req.userVerificationRequired,
        )
        val response = handle.passkeyMakeCredential(ffiRequest, nowMs)
        PasskeyCreateOutput(
            credentialId = response.credentialId,
            attestationObject = response.attestationObject,
            clientDataJson = response.clientDataJson,
            algorithm = response.algorithm,
        )
    }

    override suspend fun passkeyGetAssertion(
        req: PasskeyAssertionInput,
    ): PasskeyAssertionOutput = withContext(Dispatchers.IO) {
        val ffiRequest = FfiPasskeyAssertionRequest(
            origin = req.origin,
            rpId = req.rpId,
            challenge = req.challenge,
            allowCredentialIds = req.allowCredentialIds,
            userVerificationRequired = req.userVerificationRequired,
        )
        val response = handle.passkeyGetAssertion(ffiRequest)
        PasskeyAssertionOutput(
            credentialId = response.credentialId,
            authenticatorData = response.authenticatorData,
            clientDataJson = response.clientDataJson,
            signature = response.signature,
            userHandle = response.userHandle,
        )
    }

    override suspend fun passkeyMakeCredentialWithClientDataHash(
        req: PasskeyCreateWithHashInput,
        nowMs: Long,
    ): PasskeyCreateOutput = withContext(Dispatchers.IO) {
        val ffiRequest = FfiPasskeyCreateWithHashRequest(
            origin = req.origin,
            rpId = req.rpId,
            rpName = req.rpName,
            userId = req.userId,
            userName = req.userName,
            userDisplayName = req.userDisplayName,
            clientDataHash = req.clientDataHash,
            pubKeyCredParams = req.pubKeyCredParams,
            userVerificationRequired = req.userVerificationRequired,
        )
        val response = handle.passkeyMakeCredentialWithClientDataHash(ffiRequest, nowMs)
        PasskeyCreateOutput(
            credentialId = response.credentialId,
            attestationObject = response.attestationObject,
            clientDataJson = response.clientDataJson,
            algorithm = response.algorithm,
        )
    }

    override suspend fun passkeyGetAssertionWithClientDataHash(
        req: PasskeyAssertionWithHashInput,
    ): PasskeyAssertionOutput = withContext(Dispatchers.IO) {
        val ffiRequest = FfiPasskeyAssertionWithHashRequest(
            origin = req.origin,
            rpId = req.rpId,
            clientDataHash = req.clientDataHash,
            allowCredentialIds = req.allowCredentialIds,
            userVerificationRequired = req.userVerificationRequired,
        )
        val response = handle.passkeyGetAssertionWithClientDataHash(ffiRequest)
        PasskeyAssertionOutput(
            credentialId = response.credentialId,
            authenticatorData = response.authenticatorData,
            clientDataJson = response.clientDataJson,
            signature = response.signature,
            userHandle = response.userHandle,
        )
    }

    override suspend fun shutdown() = withContext(Dispatchers.IO) {
        if (closed) {
            return@withContext
        }
        closed = true
        try {
            handle.shutdown()
        } finally {
            handle.close()
        }
    }

    companion object {
        /** Open or create a mobile-profile encrypted vault database via `cipharx-ffi`. */
        suspend fun openMobile(
            dbPath: String,
            vaultName: String = "Personal",
        ): FfiVaultGateway = withContext(Dispatchers.IO) {
            val handle = FfiVaultHandle.openMobile(dbPath = dbPath, vaultName = vaultName)
            FfiVaultGateway(handle)
        }

        /** Public Private Base client configuration (no secrets; only publishable key). */
        fun clientConfig(): FfiClientConfig = defaultClientConfig()

        /** Compiled `cipharx-ffi` crate version string. */
        fun ffiVersion(): String = cipharxFfiVersion()
    }
}

/**
 * Process-wide vault lifecycle coordinator shared across `MainActivity`,
 * `CipharxAutofillService`, `CipharxCredentialProviderService`, and auth activities.
 *
 * Ensures [AndroidKeystoreInit.init] runs before opening the encrypted SQLite vault under
 * `filesDir/vaults/personal.db` (excluded from all cloud backups and device transfers).
 */
object VaultSessionManager {
    private const val VAULT_SUBDIR = "vaults"
    private const val DEFAULT_VAULT_FILENAME = "personal.db"
    private const val DEFAULT_VAULT_NAME = "Personal"

    private val openMutex = Mutex()

    @Volatile
    private var activeGateway: FfiVaultGateway? = null

    /** Resolve the private on-device vault database path inside app-private storage. */
    fun defaultVaultFile(context: Context): File {
        val appContext = context.applicationContext ?: context
        val vaultDir = File(appContext.filesDir, VAULT_SUBDIR)
        if (!vaultDir.exists()) {
            vaultDir.mkdirs()
        }
        return File(vaultDir, DEFAULT_VAULT_FILENAME)
    }

    /** Return the currently open gateway if initialized, or `null` when unopened. */
    fun currentOrNull(): FfiVaultGateway? = activeGateway

    /** Return `true` when the vault is either unopened or currently locked. */
    fun isLocked(): Boolean = activeGateway?.isLocked() ?: true

    /**
     * Ensure `AndroidKeystoreInit` has succeeded and return the process-wide [FfiVaultGateway],
     * opening the mobile-profile vault lazily on [Dispatchers.IO].
     */
    suspend fun getOrOpen(context: Context): FfiVaultGateway {
        activeGateway?.let { return it }
        return openMutex.withLock {
            activeGateway?.let { return@withLock it }
            val appContext = context.applicationContext ?: context
            if (!AndroidKeystoreInit.isInitialized()) {
                val ok = AndroidKeystoreInit.init(appContext)
                if (!ok) {
                    throw FfiException.Platform("AndroidKeyStore JNI initialization failed")
                }
            }
            val dbFile = defaultVaultFile(appContext)
            val gateway = FfiVaultGateway.openMobile(
                dbPath = dbFile.absolutePath,
                vaultName = DEFAULT_VAULT_NAME,
            )
            activeGateway = gateway
            gateway
        }
    }

    /** Immediately lock the open vault (evicting decryption keys and search index from RAM). */
    fun lockIfOpen() {
        val gateway = activeGateway ?: return
        try {
            if (!gateway.isLocked()) {
                gateway.lock()
            }
        } catch (_: Throwable) {
            // Best-effort fail-closed lock transition on lifecycle backgrounding.
        }
    }

    /** Lock and close the active vault handle cleanly. */
    suspend fun shutdownIfOpen() {
        openMutex.withLock {
            val gateway = activeGateway ?: return@withLock
            activeGateway = null
            try {
                gateway.shutdown()
            } catch (_: Throwable) {
                // Ensure reference is cleared even if the handle was already shut down.
            }
        }
    }
}
