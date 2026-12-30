// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package app.basepass.android.credman

import android.app.PendingIntent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import app.basepass.android.R
import app.basepass.android.vault.AutofillDomainResolver
import app.basepass.android.vault.FfiVaultGateway
import app.basepass.android.vault.VaultSessionManager
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android 14+ (API 34+) [CredentialProviderService] integrating BasePass encrypted passwords
 * and post-quantum-preferred WebAuthn passkeys into Android Credential Manager.
 *
 * Security invariants:
 * - Strictly gated at API 34 (`UPSIDE_DOWN_CAKE`) via `@RequiresApi` and runtime SDK check.
 * - Never returns vault entries while locked; emits a single [AuthenticationAction] launching
 *   `FLAG_SECURE` [CredentialProviderActivity] so the user can unlock inline.
 * - All secret reveals and passkey signing (`passkeyMakeCredential`, `passkeyGetAssertion`)
 *   execute exclusively inside `FLAG_SECURE` [CredentialProviderActivity] via `basepass-ffi`.
 * - Zero secret logging.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class BasePassCredentialProviderService : CredentialProviderService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val requestCodeCounter = AtomicInteger(10_000)

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            callback.onError(GetCredentialUnknownException("Credential Provider requires Android 14+"))
            return
        }
        if (cancellationSignal.isCanceled) {
            return
        }

        // Fail closed synchronously when locked so no vault lookup or coroutine hop runs while
        // locked, and Robolectric/instrumented tests observe deterministic locked responses.
        val gateway = VaultSessionManager.currentOrNull()
        if (gateway == null || runCatching { gateway.isLocked() }.getOrDefault(true)) {
            if (!cancellationSignal.isCanceled) {
                callback.onResult(buildLockedGetResponse())
            }
            return
        }

        val job = serviceScope.launch {
            try {
                if (gateway.isLocked()) {
                    if (!cancellationSignal.isCanceled) {
                        callback.onResult(buildLockedGetResponse())
                    }
                    return@launch
                }

                val response = buildUnlockedGetResponse(
                    context = this@BasePassCredentialProviderService,
                    gateway = gateway,
                    request = request,
                    nextRequestCode = { requestCodeCounter.incrementAndGet() },
                )
                if (!cancellationSignal.isCanceled) {
                    callback.onResult(response)
                }
            } catch (_: Throwable) {
                if (!cancellationSignal.isCanceled) {
                    // Fail closed to unlock action rather than exposing internal errors.
                    callback.onResult(buildLockedGetResponse())
                }
            }
        }

        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            callback.onError(CreateCredentialUnknownException("Credential Provider requires Android 14+"))
            return
        }
        if (cancellationSignal.isCanceled) {
            return
        }

        val icon = Icon.createWithResource(this, R.drawable.ic_basepass_mark)
        val accountName = getString(R.string.credman_create_account)

        val response = when (request) {
            is BeginCreatePublicKeyCredentialRequest -> {
                val intent = CredentialProviderActivity.createMakePasskeyIntent(this)
                val pendingIntent = PendingIntent.getActivity(
                    this,
                    requestCodeCounter.incrementAndGet(),
                    intent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val entry = CreateEntry.Builder(accountName, pendingIntent)
                    .setDescription(getString(R.string.credman_create_passkey_desc))
                    .setIcon(icon)
                    .build()
                BeginCreateCredentialResponse.Builder()
                    .setCreateEntries(listOf(entry))
                    .build()
            }

            is BeginCreatePasswordCredentialRequest -> {
                val intent = CredentialProviderActivity.createSavePasswordIntent(this)
                val pendingIntent = PendingIntent.getActivity(
                    this,
                    requestCodeCounter.incrementAndGet(),
                    intent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val entry = CreateEntry.Builder(accountName, pendingIntent)
                    .setDescription(getString(R.string.credman_create_password_desc))
                    .setIcon(icon)
                    .build()
                BeginCreateCredentialResponse.Builder()
                    .setCreateEntries(listOf(entry))
                    .build()
            }

            else -> BeginCreateCredentialResponse.Builder().build()
        }

        if (!cancellationSignal.isCanceled) {
            callback.onResult(response)
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) {
            return
        }
        // BasePass holds no sticky/auto-select session cookies outside the encrypted vault.
        callback.onResult(null)
    }

    private fun buildLockedGetResponse(): BeginGetCredentialResponse {
        val unlockIntent = CredentialProviderActivity.createUnlockIntent(this)
        val pendingIntent = PendingIntent.getActivity(
            this,
            requestCodeCounter.incrementAndGet(),
            unlockIntent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val action = AuthenticationAction(
            title = getString(R.string.credman_unlock_title),
            pendingIntent = pendingIntent,
        )
        return BeginGetCredentialResponse.Builder()
            .setAuthenticationActions(listOf(action))
            .build()
    }

    companion object {
        /**
         * FIDO / AndroidX Credential Manager privileged browser allowlist JSON passed to
         * `CallingAppInfo.getOrigin(...)`.
         *
         * Pins verified official release APK SHA-256 signing-certificate fingerprints for
         * Google Chrome (`com.android.chrome`) and Mozilla Firefox (`org.mozilla.firefox`) so
         * only cryptographically authenticated browsers can assert web origins on behalf of
         * Relying Parties; any unpinned caller attempting to pass an origin fails closed.
         */
        const val PRIVILEGED_BROWSER_ALLOWLIST_JSON: String =
            """{"apps":[""" +
                """{"type":"android","info":{"package_name":"com.android.chrome","signatures":[{"build":"release","cert_fingerprint_sha256":"F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"}]}},""" +
                """{"type":"android","info":{"package_name":"org.mozilla.firefox","signatures":[{"build":"release","cert_fingerprint_sha256":"A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"}]}}""" +
                """]}"""

        /**
         * Safely query and validate a privileged browser origin from [CallingAppInfo] without
         * crashing on native callers or untrusted origin-spoofing attempts.
         */
        fun extractVerifiedOriginOrNull(callingAppInfo: CallingAppInfo?): String? {
            if (callingAppInfo == null) return null
            val origin = runCatching {
                callingAppInfo.getOrigin(PRIVILEGED_BROWSER_ALLOWLIST_JSON)
            }.getOrNull()?.trim() ?: return null
            return origin.takeIf {
                it.startsWith("https://") || it.startsWith("http://localhost")
            }
        }

        /**
         * Populate unlocked [BeginGetCredentialResponse] entries for password & passkey options.
         * Shared by [BasePassCredentialProviderService] and [CredentialProviderActivity] after unlock.
         */
        suspend fun buildUnlockedGetResponse(
            context: android.content.Context,
            gateway: FfiVaultGateway,
            request: BeginGetCredentialRequest,
            nextRequestCode: () -> Int,
        ): BeginGetCredentialResponse {
            val entries = mutableListOf<CredentialEntry>()
            val callingAppInfo = request.callingAppInfo
            val verifiedBrowserOrigin = extractVerifiedOriginOrNull(callingAppInfo)
            val passwordIcon = Icon.createWithResource(context, R.drawable.ic_key)
            val passkeyIcon = Icon.createWithResource(context, R.drawable.ic_shield_check)

            for (option in request.beginGetCredentialOptions) {
                when (option) {
                    is BeginGetPasswordOption -> {
                        val lookupUri = resolvePasswordLookupUri(callingAppInfo, verifiedBrowserOrigin)
                            ?: continue
                        val matches = gateway.lookupForUri(lookupUri)
                        val allowedUsers = option.allowedUserIds
                        for (candidate in matches) {
                            val username = candidate.username?.takeIf { it.isNotBlank() } ?: continue
                            if (allowedUsers.isNotEmpty() && username !in allowedUsers) {
                                continue
                            }
                            val intent = CredentialProviderActivity.createGetPasswordIntent(
                                context = context,
                                itemId = candidate.itemId,
                            )
                            val pendingIntent = PendingIntent.getActivity(
                                context,
                                nextRequestCode(),
                                intent,
                                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                            )
                            entries.add(
                                PasswordCredentialEntry.Builder(
                                    context = context,
                                    username = username,
                                    pendingIntent = pendingIntent,
                                    beginGetPasswordOption = option,
                                )
                                    .setDisplayName(candidate.title)
                                    .setIcon(passwordIcon)
                                    .build(),
                            )
                        }
                    }

                    is BeginGetPublicKeyCredentialOption -> {
                        val rpId = WebAuthnJsonCodec.extractRpId(option.requestJson) ?: continue
                        val lookupUri = "https://$rpId"
                        val matches = gateway.lookupForUri(lookupUri).filter { it.hasPasskey }
                        for (candidate in matches) {
                            val username = candidate.username?.takeIf { it.isNotBlank() }
                                ?: candidate.title
                            val intent = CredentialProviderActivity.createGetPasskeyIntent(
                                context = context,
                                itemId = candidate.itemId,
                            )
                            val pendingIntent = PendingIntent.getActivity(
                                context,
                                nextRequestCode(),
                                intent,
                                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                            )
                            entries.add(
                                PublicKeyCredentialEntry.Builder(
                                    context = context,
                                    username = username,
                                    pendingIntent = pendingIntent,
                                    beginGetPublicKeyCredentialOption = option,
                                )
                                    .setDisplayName(candidate.title)
                                    .setIcon(passkeyIcon)
                                    .build(),
                            )
                        }
                    }
                }
            }

            return BeginGetCredentialResponse.Builder()
                .setCredentialEntries(entries)
                .build()
        }

        private fun resolvePasswordLookupUri(
            callingAppInfo: CallingAppInfo?,
            verifiedBrowserOrigin: String?,
        ): String? {
            if (!verifiedBrowserOrigin.isNullOrBlank() && verifiedBrowserOrigin.startsWith("https://")) {
                return verifiedBrowserOrigin
            }
            val pkg = callingAppInfo?.packageName ?: return null
            return AutofillDomainResolver.resolveTargetUri(
                packageName = pkg,
                webDomain = null,
                webScheme = null,
            )
        }
    }
}
