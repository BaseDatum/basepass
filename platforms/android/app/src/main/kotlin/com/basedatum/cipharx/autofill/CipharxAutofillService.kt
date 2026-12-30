// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.autofill

import android.app.PendingIntent
import android.app.slice.Slice
import android.app.slice.SliceSpec
import android.content.Context
import android.content.IntentSender
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import com.basedatum.cipharx.R
import com.basedatum.cipharx.vault.CredentialCandidate
import com.basedatum.cipharx.vault.VaultItemDraft
import com.basedatum.cipharx.vault.VaultSessionManager
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android 8.0+ (API 26+) [AutofillService] backed by Rune-free `cipharx-ffi`.
 *
 * Security invariants:
 * - Strictly fail-closed when the vault is locked: never returns decrypted credentials or even
 *   vault item metadata while locked; instead returns an authentication-gated [FillResponse]
 *   launching `FLAG_SECURE` [AutofillAuthActivity].
 * - Verifies browser `webDomain` origins against [com.basedatum.cipharx.vault.AutofillDomainResolver.TRUSTED_BROWSER_PACKAGES].
 * - Defers secret decryption (`revealCredential`) until the user explicitly taps a specific
 *   dataset inside the Android autofill sheet or IME inline suggestion strip (API 30+).
 * - Isolates all API 30+ `InlinePresentation` / `Slice` references inside [Api30InlineHelper]
 *   so API 26–29 ART verification never touches missing framework classes.
 * - Never writes usernames, passwords, or TOTP codes to `android.util.Log`.
 */
class CipharxAutofillService : AutofillService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val requestCodeCounter = AtomicInteger(1000)

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) {
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = AssistStructureParser.parse(structure)
        val targetUri = parsed.targetUri
        if (targetUri == null || !parsed.hasFillableFields) {
            callback.onSuccess(null)
            return
        }

        // Fail closed synchronously when locked so no vault lookup or coroutine hop runs while
        // locked, and Robolectric/instrumented tests observe deterministic locked responses.
        val gateway = VaultSessionManager.currentOrNull()
        if (gateway == null || runCatching { gateway.isLocked() }.getOrDefault(true)) {
            if (!cancellationSignal.isCanceled) {
                callback.onSuccess(buildLockedFillResponse(request, parsed, targetUri))
            }
            return
        }

        val job = serviceScope.launch {
            try {
                if (gateway.isLocked()) {
                    if (!cancellationSignal.isCanceled) {
                        callback.onSuccess(buildLockedFillResponse(request, parsed, targetUri))
                    }
                    return@launch
                }

                val candidates = gateway.lookupForUri(targetUri)
                if (cancellationSignal.isCanceled) {
                    return@launch
                }
                if (candidates.isEmpty()) {
                    val saveOnly = buildSaveOnlyResponse(parsed)
                    callback.onSuccess(saveOnly)
                    return@launch
                }

                val response = buildUnlockedFillResponse(request, parsed, targetUri, candidates)
                if (!cancellationSignal.isCanceled) {
                    callback.onSuccess(response)
                }
            } catch (_: Throwable) {
                if (!cancellationSignal.isCanceled) {
                    // Fail closed to unlock prompt on locked/invalidated handle or platform error.
                    callback.onSuccess(buildLockedFillResponse(request, parsed, targetUri))
                }
            }
        }

        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    override fun onSaveRequest(
        request: SaveRequest,
        callback: SaveCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onFailure("No form structure available to save")
            return
        }

        val extracted = AssistStructureParser.extractSubmittedCredentials(structure)
        if (extracted == null) {
            callback.onFailure("Unable to verify target origin or password for saving credentials")
            return
        }

        val gateway = VaultSessionManager.currentOrNull()
        if (gateway == null || runCatching { gateway.isLocked() }.getOrDefault(true)) {
            callback.onFailure("Unlock CiphArx before saving new credentials")
            return
        }

        serviceScope.launch {
            try {
                if (gateway.isLocked()) {
                    callback.onFailure("Unlock CiphArx before saving new credentials")
                    return@launch
                }
                val draft = VaultItemDraft(
                    itemId = null,
                    itemType = "login",
                    title = extracted.title,
                    username = extracted.username,
                    password = extracted.password,
                    urls = listOf(extracted.targetUri),
                )
                gateway.putItemDraft(draft, nowMs = System.currentTimeMillis())
                callback.onSuccess()
            } catch (_: Throwable) {
                // Fail cleanly without logging or leaking plaintext credentials.
                callback.onFailure("Failed to save credentials into CiphArx")
            }
        }
    }

    private fun buildLockedFillResponse(
        request: FillRequest,
        parsed: ParsedAutofillForm<AutofillId>,
        targetUri: String,
    ): FillResponse {
        val title = getString(R.string.autofill_unlock_title)
        val subtitle = getString(R.string.autofill_unlock_subtitle)
        val presentation = buildRemoteViewsPresentation(title, subtitle)

        val authIntent = AutofillAuthActivity.createUnlockIntent(
            context = this,
            targetUri = targetUri,
            usernameIds = ArrayList(parsed.usernameIds),
            passwordIds = ArrayList(parsed.passwordIds),
            otpIds = ArrayList(parsed.otpIds),
        )
        val pendingIntent = PendingIntent.getActivity(
            this,
            requestCodeCounter.incrementAndGet(),
            authIntent,
            pendingIntentFlags(),
        )

        val responseBuilder = FillResponse.Builder()
        val allIds = parsed.allFieldIds.toTypedArray()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Api30InlineHelper.setAuthenticationWithOptionalInline(
                context = this,
                request = request,
                responseBuilder = responseBuilder,
                allIds = allIds,
                intentSender = pendingIntent.intentSender,
                presentation = presentation,
                title = title,
                subtitle = subtitle,
                attribution = pendingIntent,
            )
        } else {
            @Suppress("DEPRECATION")
            responseBuilder.setAuthentication(
                allIds,
                pendingIntent.intentSender,
                presentation,
            )
        }

        buildSaveInfo(parsed)?.let { responseBuilder.setSaveInfo(it) }
        return responseBuilder.build()
    }

    private fun buildUnlockedFillResponse(
        request: FillRequest,
        parsed: ParsedAutofillForm<AutofillId>,
        targetUri: String,
        candidates: List<CredentialCandidate>,
    ): FillResponse {
        val responseBuilder = FillResponse.Builder()

        candidates.forEachIndexed { index, candidate ->
            val title = candidate.title.ifBlank { candidate.primaryDomain ?: getString(R.string.app_name) }
            val subtitle = candidate.username?.takeIf { it.isNotBlank() }
                ?: candidate.primaryDomain
                ?: targetUri
            val presentation = buildRemoteViewsPresentation(title, subtitle)

            val itemIntent = AutofillAuthActivity.createRevealDatasetIntent(
                context = this,
                itemId = candidate.itemId,
                targetUri = targetUri,
                usernameIds = ArrayList(parsed.usernameIds),
                passwordIds = ArrayList(parsed.passwordIds),
                otpIds = ArrayList(parsed.otpIds),
            )
            val pendingIntent = PendingIntent.getActivity(
                this,
                requestCodeCounter.incrementAndGet(),
                itemIntent,
                pendingIntentFlags(),
            )

            @Suppress("DEPRECATION")
            val datasetBuilder = Dataset.Builder(presentation)
                .setAuthentication(pendingIntent.intentSender)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Api30InlineHelper.applyOptionalInlinePresentation(
                    context = this,
                    request = request,
                    datasetBuilder = datasetBuilder,
                    index = index,
                    title = title,
                    subtitle = subtitle,
                    attribution = pendingIntent,
                )
            }

            // Bind field IDs with empty placeholder values; actual secrets are decrypted and
            // populated only in AutofillAuthActivity after the user explicitly chooses this item.
            for (id in parsed.allFieldIds) {
                @Suppress("DEPRECATION")
                datasetBuilder.setValue(id, AutofillValue.forText(""))
            }

            responseBuilder.addDataset(datasetBuilder.build())
        }

        buildSaveInfo(parsed)?.let { responseBuilder.setSaveInfo(it) }
        return responseBuilder.build()
    }

    private fun buildSaveOnlyResponse(parsed: ParsedAutofillForm<AutofillId>): FillResponse? {
        val saveInfo = buildSaveInfo(parsed) ?: return null
        return FillResponse.Builder().setSaveInfo(saveInfo).build()
    }

    private fun buildSaveInfo(parsed: ParsedAutofillForm<AutofillId>): SaveInfo? {
        var saveTypes = 0
        val requiredIds = mutableListOf<AutofillId>()
        if (parsed.usernameIds.isNotEmpty()) {
            saveTypes = saveTypes or SaveInfo.SAVE_DATA_TYPE_USERNAME
            requiredIds.addAll(parsed.usernameIds)
        }
        if (parsed.passwordIds.isNotEmpty()) {
            saveTypes = saveTypes or SaveInfo.SAVE_DATA_TYPE_PASSWORD
            requiredIds.addAll(parsed.passwordIds)
        }
        if (saveTypes == 0 || requiredIds.isEmpty()) {
            return null
        }
        return SaveInfo.Builder(saveTypes, requiredIds.toTypedArray()).build()
    }

    private fun buildRemoteViewsPresentation(title: String, subtitle: String): RemoteViews =
        RemoteViews(packageName, R.layout.item_autofill_dataset).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
        }

    private fun pendingIntentFlags(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT
        } else {
            PendingIntent.FLAG_CANCEL_CURRENT
        }

    /**
     * API 30+ (Android 11+) helper isolating `InlinePresentation`, `InlineSuggestionsRequest`,
     * `Slice`, and `SliceSpec` into a separate class so API 26–29 ART verification never touches
     * post-API-26 classes.
     */
    @RequiresApi(Build.VERSION_CODES.R)
    private object Api30InlineHelper {

        fun setAuthenticationWithOptionalInline(
            context: Context,
            request: FillRequest,
            responseBuilder: FillResponse.Builder,
            allIds: Array<AutofillId>,
            intentSender: IntentSender,
            presentation: RemoteViews,
            title: String,
            subtitle: String,
            attribution: PendingIntent,
        ) {
            val inlinePresentation = buildInlinePresentationOrNull(
                context = context,
                request = request,
                index = 0,
                title = title,
                subtitle = subtitle,
                attribution = attribution,
            )
            @Suppress("DEPRECATION")
            if (inlinePresentation != null) {
                responseBuilder.setAuthentication(
                    allIds,
                    intentSender,
                    presentation,
                    inlinePresentation,
                )
            } else {
                responseBuilder.setAuthentication(
                    allIds,
                    intentSender,
                    presentation,
                )
            }
        }

        fun applyOptionalInlinePresentation(
            context: Context,
            request: FillRequest,
            datasetBuilder: Dataset.Builder,
            index: Int,
            title: String,
            subtitle: String,
            attribution: PendingIntent,
        ) {
            buildInlinePresentationOrNull(
                context = context,
                request = request,
                index = index,
                title = title,
                subtitle = subtitle,
                attribution = attribution,
            )?.let { inlinePresentation ->
                @Suppress("DEPRECATION")
                datasetBuilder.setInlinePresentation(inlinePresentation)
            }
        }

        private fun buildInlinePresentationOrNull(
            context: Context,
            request: FillRequest,
            index: Int,
            title: String,
            subtitle: String,
            attribution: PendingIntent,
        ): InlinePresentation? {
            val inlineRequest = request.inlineSuggestionsRequest ?: return null
            val specs = inlineRequest.inlinePresentationSpecs
            if (specs.isEmpty()) {
                return null
            }
            val maxCount = inlineRequest.maxSuggestionCount
            if (maxCount >= 0 && index >= maxCount) {
                return null
            }
            val spec = specs[index.coerceAtMost(specs.lastIndex)]
            return try {
                val sliceSpec = SliceSpec("androidx.autofill.inline.ui.version:v1", 1)
                val icon = Icon.createWithResource(context, R.drawable.ic_cipharx_mark)
                val sliceBuilder = Slice.Builder(Uri.parse("inline.slice"), sliceSpec)
                    .addText(title, null, listOf("inline_title"))
                    .addText(subtitle, null, listOf("inline_subtitle"))
                    .addText("$title $subtitle", null, listOf("inline_content_description"))
                    .addIcon(icon, null, listOf("inline_start_icon"))
                    .addAction(
                        attribution,
                        Slice.Builder(Uri.parse("inline.slice"), sliceSpec).build(),
                        null,
                    )
                InlinePresentation(sliceBuilder.build(), spec, false)
            } catch (_: Throwable) {
                null
            }
        }
    }
}
