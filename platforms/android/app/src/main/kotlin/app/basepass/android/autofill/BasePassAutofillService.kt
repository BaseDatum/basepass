// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package app.basepass.android.autofill

import android.app.PendingIntent
import android.app.slice.Slice
import android.app.slice.SliceSpec
import android.content.Intent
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
import app.basepass.android.R
import app.basepass.android.vault.CredentialCandidate
import app.basepass.android.vault.VaultSessionManager
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android 8.0+ (API 26+) [AutofillService] backed by Rune-free `basepass-ffi`.
 *
 * Security invariants:
 * - Strictly fail-closed when the vault is locked: never returns decrypted credentials or even
 *   vault item metadata while locked; instead returns an authentication-gated [FillResponse]
 *   launching `FLAG_SECURE` [AutofillAuthActivity].
 * - Verifies browser `webDomain` origins against [app.basepass.android.vault.AutofillDomainResolver.TRUSTED_BROWSER_PACKAGES].
 * - Defers secret decryption (`revealCredential`) until the user explicitly taps a specific
 *   dataset inside the Android autofill sheet or IME inline suggestion strip (API 30+).
 * - Never writes usernames, passwords, or TOTP codes to `android.util.Log`.
 */
class BasePassAutofillService : AutofillService() {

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

        val job = serviceScope.launch {
            try {
                val gateway = VaultSessionManager.currentOrNull()
                if (gateway == null || gateway.isLocked()) {
                    val lockedResponse = buildLockedFillResponse(request, parsed, targetUri)
                    if (!cancellationSignal.isCanceled) {
                        callback.onSuccess(lockedResponse)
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

        val parsed = AssistStructureParser.parse(structure)
        if (parsed.targetUri == null) {
            callback.onFailure("Unable to verify target origin for saving credentials")
            return
        }

        // Frozen Wave 5 `FfiVaultHandle` does not yet expose a `put_item` write seam (Contract §12 Q2).
        // Fail cleanly without logging or persisting any plaintext form values.
        callback.onFailure("Save new logins inside BasePass (direct Autofill write seam pending)")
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
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
        )

        val responseBuilder = FillResponse.Builder()
        val allIds = parsed.allFieldIds.toTypedArray()

        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            buildInlinePresentationOrNull(request, 0, title, subtitle, pendingIntent)
        } else {
            null
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
            responseBuilder.setAuthentication(
                allIds,
                pendingIntent.intentSender,
                presentation,
                inlinePresentation,
            )
        } else {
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
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
            )

            @Suppress("DEPRECATION")
            val datasetBuilder = Dataset.Builder(presentation)
                .setAuthentication(pendingIntent.intentSender)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                buildInlinePresentationOrNull(request, index, title, subtitle, pendingIntent)?.let {
                    @Suppress("DEPRECATION")
                    datasetBuilder.setInlinePresentation(it)
                }
            }

            // Bind field IDs with null placeholder values; actual secrets are decrypted and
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

    @RequiresApi(Build.VERSION_CODES.R)
    private fun buildInlinePresentationOrNull(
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
            val icon = Icon.createWithResource(this, R.drawable.ic_basepass_mark)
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
