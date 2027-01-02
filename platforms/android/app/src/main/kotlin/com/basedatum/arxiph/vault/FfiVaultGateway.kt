// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph.vault

import android.content.Context
import com.basedatum.arxiph.ffi.AndroidKeystoreInit
import com.basedatum.arxiph.ffi.FfiAndroidAssetLinkProof
import com.basedatum.arxiph.ffi.FfiBiometricProvider
import com.basedatum.arxiph.ffi.FfiClientConfig
import com.basedatum.arxiph.ffi.FfiException
import com.basedatum.arxiph.ffi.FfiItemDraft
import com.basedatum.arxiph.ffi.FfiItemSummary
import com.basedatum.arxiph.ffi.FfiPasskeyAssertionAndroidNativeRequest
import com.basedatum.arxiph.ffi.FfiPasskeyAssertionRequest
import com.basedatum.arxiph.ffi.FfiPasskeyAssertionWithHashRequest
import com.basedatum.arxiph.ffi.FfiPasskeyAuthenticator
import com.basedatum.arxiph.ffi.FfiPasskeyCreateAndroidNativeRequest
import com.basedatum.arxiph.ffi.FfiPasskeyCreateRequest
import com.basedatum.arxiph.ffi.FfiPasskeyCreateWithHashRequest
import com.basedatum.arxiph.ffi.FfiVaultHandle
import com.basedatum.arxiph.ffi.FfiVirtualDeviceStatus
import com.basedatum.arxiph.ffi.FfiWakeConfig
import com.basedatum.arxiph.ffi.arxiphFfiVersion
import com.basedatum.arxiph.ffi.resolveClientConfig
import com.basedatum.arxiph.ffi.virtualDevicePricingNotice
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Concrete [ArxiphVaultGateway] backed by UniFFI 0.31 [FfiVaultHandle] (Seam §4.7).
 *
 * Keeps all FFI calls strictly off the Android main UI thread when suspending and delegates
 * mobile `19 MiB` Argon2id KDF, biometric unlock & removal, Passkey PRF unlock, full CRUD,
 * TOTP generation, PQ-preferred WebAuthn passkeys, bounded sync, and push wake directly to
 * `crates/arxiph-ffi`.
 */
class FfiVaultGateway(
    private val handle: FfiVaultHandle,
) : ArxiphVaultGateway {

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

    /** Change the configured master password using `KdfTargetProfile::MobileLowMemory` (Seam §4.7). */
    fun changeMasterPasswordMobile(currentPassword: String, newPassword: String) {
        handle.changeMasterPasswordMobile(currentPassword, newPassword)
    }

    /** Enroll Android `BiometricPrompt` + `AndroidKeyStore` unlock on this vault. */
    fun configureBiometricMobile(
        currentPassword: String,
        prompt: String,
        provider: FfiBiometricProvider,
    ) {
        handle.configureBiometricMobile(currentPassword, prompt, provider)
    }

    /** Remove the configured biometric unlock slot (Seam §4.7). */
    fun removeBiometricMobile(provider: FfiBiometricProvider) {
        handle.removeBiometricMobile(provider)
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

    /** List non-secret vault item summaries (Seam §4.7). */
    suspend fun listItems(includeTrashed: Boolean = false): List<VaultItemSummary> =
        withContext(Dispatchers.IO) {
            handle.listItems(includeTrashed).map(::mapSummary)
        }

    /** Search active vault items via the unlocked in-memory index (Seam §4.7). */
    suspend fun searchItems(query: String, limit: Int = 100): List<VaultItemSummary> =
        withContext(Dispatchers.IO) {
            handle.searchItems(query, limit.coerceAtLeast(0).toUInt()).map(::mapSummary)
        }

    /** Load and decrypt an editable [VaultItemDraft] (Seam §4.7). */
    suspend fun getItemDraft(itemId: String): VaultItemDraft = withContext(Dispatchers.IO) {
        val draft = handle.getItemDraft(itemId)
        VaultItemDraft(
            itemId = draft.itemId,
            itemType = draft.itemType,
            title = draft.title,
            username = draft.username,
            password = draft.password,
            urls = draft.urls,
            totpUri = draft.totpUri,
            notes = draft.notes,
            tags = draft.tags,
            favorite = draft.favorite,
        )
    }

    /** Create or update a vault item from [VaultItemDraft] (Seam §4.7). */
    suspend fun putItemDraft(
        draft: VaultItemDraft,
        nowMs: Long = System.currentTimeMillis(),
    ): VaultItemSummary = withContext(Dispatchers.IO) {
        val ffiDraft = FfiItemDraft(
            itemId = draft.itemId,
            itemType = draft.itemType,
            title = draft.title,
            username = draft.username,
            password = draft.password,
            urls = draft.urls,
            totpUri = draft.totpUri,
            notes = draft.notes,
            tags = draft.tags,
            favorite = draft.favorite,
        )
        mapSummary(handle.putItemDraft(ffiDraft, nowMs.coerceAtLeast(0L).toULong()))
    }

    /** Soft-delete or permanently purge an item (Seam §4.7). */
    suspend fun deleteItem(
        itemId: String,
        permanent: Boolean = false,
        nowMs: Long = System.currentTimeMillis(),
    ) = withContext(Dispatchers.IO) {
        handle.deleteItem(itemId, permanent, nowMs.coerceAtLeast(0L).toULong())
    }

    /** Generate a cryptographically random password via `arxiph-core` (Seam §4.7). */
    fun generatePasswordMobile(length: Int = 24, symbols: Boolean = true): String =
        handle.generatePasswordMobile(length.coerceIn(8, 128).toUInt(), symbols)

    /** Create a single-use device enrolment invite token (Seam §4.7). */
    fun createDeviceInvite(): String = handle.createDeviceInvite()

    /** Return current Private Base sync observability snapshot (Seam §4.7). */
    fun syncStatus(): VaultSyncStatus {
        val s = handle.syncStatus()
        return VaultSyncStatus(
            connectedPeers = s.connectedPeers.toInt(),
            isStuck = s.isStuck,
            fullySynced = s.fullySynced,
            parkedChanges = s.parkedChanges.toLong(),
            activeConditions = s.activeConditions.toInt(),
        )
    }

    /**
     * Configure optional Private Base sign-in and connect the hosted Virtual Device (after every
     * unlock). Business states (signed out, not enabled, unreachable) are statuses, not errors.
     */
    suspend fun connectVirtualDevice(): FfiVirtualDeviceStatus = withContext(Dispatchers.IO) {
        handle.connectVirtualDevice()
    }

    /** Last hosted Virtual Device status (no network I/O). */
    fun virtualDeviceStatus(): FfiVirtualDeviceStatus = handle.virtualDeviceStatus()

    /** Email a one-time sign-in code; returns the `otpId` for [verifyEmailSignIn]. */
    suspend fun startEmailSignIn(email: String): String = withContext(Dispatchers.IO) {
        handle.startEmailSignIn(email)
    }

    /** Finish email sign-in and reconnect the Virtual Device. */
    suspend fun verifyEmailSignIn(otpId: String, code: String): FfiVirtualDeviceStatus =
        withContext(Dispatchers.IO) { handle.verifyEmailSignIn(otpId, code) }

    /** Sign out on this device; the vault and peer-to-peer sync keep working. */
    suspend fun signOutHosted(): FfiVirtualDeviceStatus = withContext(Dispatchers.IO) {
        handle.signOutHosted()
    }

    /** Start background sync (Seam §4.7). */
    suspend fun startSync() = withContext(Dispatchers.IO) {
        handle.startSync()
    }

    /** Stop background sync (Seam §4.7). */
    suspend fun stopSync() = withContext(Dispatchers.IO) {
        handle.stopSync()
    }

    /** Execute a bounded, resumable catch-up window for at most [maxMs] ms (Seam §4.7). */
    suspend fun syncForAtMostMs(maxMs: Long): VaultSyncWindowReport = withContext(Dispatchers.IO) {
        val r = handle.syncForAtMostMs(maxMs.coerceAtLeast(1L).toULong())
        VaultSyncWindowReport(
            completed = r.completed,
            budgetExhausted = r.budgetExhausted,
            resumed = r.resumed,
            recordsSent = r.recordsSent.toLong(),
            recordsReceived = r.recordsReceived.toLong(),
            elapsedMs = r.elapsedMs.toLong(),
            lastError = r.lastError,
        )
    }

    /** Configure encrypted push wake-up (FCM, UnifiedPush, or Off; Seam §4.7). */
    fun configurePushWake(config: VaultWakeConfig) {
        handle.configurePushWake(
            FfiWakeConfig(
                channel = config.channel,
                token = config.token,
                bundleOrPackage = config.bundleOrPackage,
                apnsSandbox = config.apnsSandbox,
            ),
        )
    }

    /** Handle an inbound silent push notification JSON payload (Seam §4.7). */
    suspend fun handlePushWakeJson(payloadJson: String): Boolean = withContext(Dispatchers.IO) {
        handle.handlePushWakeJson(payloadJson)
    }

    /** Return count of raw encrypted sync batches currently parked while locked (Seam §4.7). */
    fun parkStatusCount(): Long = handle.parkStatusCount().toLong()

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
            userVerified = req.userVerified,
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
            userVerified = req.userVerified,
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
            userVerified = req.userVerified,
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
            userVerified = req.userVerified,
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

    override suspend fun passkeyMakeCredentialAndroidNative(
        req: PasskeyCreateAndroidNativeInput,
        nowMs: Long,
    ): PasskeyCreateOutput = withContext(Dispatchers.IO) {
        val ffiRequest = FfiPasskeyCreateAndroidNativeRequest(
            rpId = req.rpId,
            rpName = req.rpName,
            userId = req.userId,
            userName = req.userName,
            userDisplayName = req.userDisplayName,
            challenge = req.challenge,
            pubKeyCredParams = req.pubKeyCredParams,
            userVerificationRequired = req.userVerificationRequired,
            userVerified = req.userVerified,
            assetLinkProof = FfiAndroidAssetLinkProof(
                packageName = req.assetLinkProof.packageName,
                signingCertSha256 = req.assetLinkProof.signingCertSha256,
                assetLinksJson = req.assetLinkProof.assetLinksJson,
            ),
        )
        val response = handle.passkeyMakeCredentialAndroidNative(ffiRequest, nowMs)
        PasskeyCreateOutput(
            credentialId = response.credentialId,
            attestationObject = response.attestationObject,
            clientDataJson = response.clientDataJson,
            algorithm = response.algorithm,
        )
    }

    override suspend fun passkeyGetAssertionAndroidNative(
        req: PasskeyAssertionAndroidNativeInput,
    ): PasskeyAssertionOutput = withContext(Dispatchers.IO) {
        val ffiRequest = FfiPasskeyAssertionAndroidNativeRequest(
            rpId = req.rpId,
            challenge = req.challenge,
            allowCredentialIds = req.allowCredentialIds,
            userVerificationRequired = req.userVerificationRequired,
            userVerified = req.userVerified,
            assetLinkProof = FfiAndroidAssetLinkProof(
                packageName = req.assetLinkProof.packageName,
                signingCertSha256 = req.assetLinkProof.signingCertSha256,
                assetLinksJson = req.assetLinkProof.assetLinksJson,
            ),
        )
        val response = handle.passkeyGetAssertionAndroidNative(ffiRequest)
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

    private fun mapSummary(item: FfiItemSummary): VaultItemSummary = VaultItemSummary(
        itemId = item.itemId,
        vaultId = item.vaultId,
        itemType = item.itemType,
        title = item.title,
        subtitle = item.subtitle,
        primaryDomain = item.primaryDomain,
        favorite = item.favorite,
        hasTotp = item.hasTotp,
        hasPasskey = item.hasPasskey,
        updatedAtMs = item.updatedAtMs.toLong(),
        deletedAtMs = item.deletedAtMs?.toLong(),
    )

    companion object {
        /** Shared "free for now, paid later" Virtual Device notice (same string on every platform). */
        fun pricingNotice(): String = virtualDevicePricingNotice()

        /** Open or create a lean local mobile-profile vault (autofill / CredMan extensions). */
        suspend fun openMobile(
            dbPath: String,
            vaultName: String = "Personal",
        ): FfiVaultGateway = withContext(Dispatchers.IO) {
            val handle = FfiVaultHandle.openMobile(dbPath = dbPath, vaultName = vaultName)
            FfiVaultGateway(handle)
        }

        /** Open or create a synced mobile-profile vault for the main app and background workers. */
        suspend fun openMobileSynced(
            dbPath: String,
            vaultName: String = "Personal",
            config: FfiClientConfig = clientConfig(),
        ): FfiVaultGateway = withContext(Dispatchers.IO) {
            val handle = FfiVaultHandle.openMobileSynced(
                dbPath = dbPath,
                vaultName = vaultName,
                config = config,
            )
            FfiVaultGateway(handle)
        }

        /** Join an existing Private Base account with a single-use device invite token. */
        suspend fun joinMobile(
            dbPath: String,
            vaultName: String = "Personal",
            invite: String,
            config: FfiClientConfig = clientConfig(),
        ): FfiVaultGateway = withContext(Dispatchers.IO) {
            val handle = FfiVaultHandle.joinMobile(
                dbPath = dbPath,
                vaultName = vaultName,
                invite = invite,
                config = config,
            )
            FfiVaultGateway(handle)
        }

        /** Public Private Base client configuration (no secrets; Seam §4.7). */
        fun clientConfig(): FfiClientConfig = resolveClientConfig()

        /** Compiled `arxiph-ffi` crate version string. */
        fun ffiVersion(): String = arxiphFfiVersion()
    }
}

/**
 * Process-wide vault lifecycle coordinator shared across `MainActivity`,
 * `ArxiphAutofillService`, `ArxiphCredentialProviderService`, `VaultSyncWorker`, and auth activities.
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
     * opening the lean mobile-profile vault lazily on [Dispatchers.IO].
     */
    suspend fun getOrOpen(context: Context): FfiVaultGateway =
        getOrOpenInternal(context = context, synced = false)

    /**
     * Open (or reuse) the process-wide [FfiVaultGateway] with Private Base background sync enabled
     * (`MainActivity` and `VaultSyncWorker`).
     */
    suspend fun getOrOpenSynced(context: Context): FfiVaultGateway =
        getOrOpenInternal(context = context, synced = true)

    private suspend fun getOrOpenInternal(context: Context, synced: Boolean): FfiVaultGateway {
        activeGateway?.let { return it }
        return openMutex.withLock {
            activeGateway?.let { return@withLock it }
            val appContext = context.applicationContext ?: context
            ensureKeystoreInitialized(appContext)
            val dbFile = defaultVaultFile(appContext)
            val gateway = if (synced) {
                FfiVaultGateway.openMobileSynced(
                    dbPath = dbFile.absolutePath,
                    vaultName = DEFAULT_VAULT_NAME,
                )
            } else {
                FfiVaultGateway.openMobile(
                    dbPath = dbFile.absolutePath,
                    vaultName = DEFAULT_VAULT_NAME,
                )
            }
            activeGateway = gateway
            gateway
        }
    }

    /** Close any active handle and join an existing Private Base account via single-use invite. */
    suspend fun joinWithInvite(context: Context, invite: String): FfiVaultGateway =
        openMutex.withLock {
            val appContext = context.applicationContext ?: context
            ensureKeystoreInitialized(appContext)
            activeGateway?.let { existing ->
                activeGateway = null
                runCatching { existing.shutdown() }
            }
            val dbFile = defaultVaultFile(appContext)
            val gateway = FfiVaultGateway.joinMobile(
                dbPath = dbFile.absolutePath,
                vaultName = DEFAULT_VAULT_NAME,
                invite = invite,
            )
            activeGateway = gateway
            gateway
        }

    /** Forward an inbound silent push JSON payload (FCM `data` map or UnifiedPush) to Private Base. */
    suspend fun handleSilentPushJson(context: Context, payloadJson: String): Boolean {
        val gateway = getOrOpenSynced(context)
        return gateway.handlePushWakeJson(payloadJson)
    }

    private fun ensureKeystoreInitialized(appContext: Context) {
        if (!AndroidKeystoreInit.isInitialized()) {
            val ok = AndroidKeystoreInit.init(appContext)
            if (!ok) {
                throw FfiException.Platform("AndroidKeyStore JNI initialization failed")
            }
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
