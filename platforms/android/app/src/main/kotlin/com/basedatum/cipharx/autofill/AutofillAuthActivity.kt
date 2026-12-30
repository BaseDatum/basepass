// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.autofill

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.text.InputType
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RemoteViews
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.IntentCompat
import com.basedatum.cipharx.adapters.CipharxAndroidBiometricProvider
import com.basedatum.cipharx.R
import com.basedatum.cipharx.vault.CredentialCandidate
import com.basedatum.cipharx.vault.FfiVaultGateway
import com.basedatum.cipharx.vault.VaultSessionManager
import com.basedatum.cipharx.tokens.CipharxTokens
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * `FLAG_SECURE` authentication & credential-reveal activity invoked by [CipharxAutofillService].
 *
 * Handles:
 * - Unlocking a locked vault via Android `BiometricPrompt` or master password before listing
 *   matching autofill candidates for `targetUri`.
 * - Revealing the selected item's username, password, and optional live TOTP code via
 *   `FfiVaultHandle.revealCredential` and returning the populated [Dataset] in
 *   `AutofillManager.EXTRA_AUTHENTICATION_RESULT`.
 */
class AutofillAuthActivity : AppCompatActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private var mode: String = MODE_UNLOCK_AND_LIST
    private var targetUri: String = ""
    private var itemId: String? = null
    private var usernameIds: ArrayList<AutofillId> = arrayListOf()
    private var passwordIds: ArrayList<AutofillId> = arrayListOf()
    private var otpIds: ArrayList<AutofillId> = arrayListOf()

    private lateinit var statusLabel: TextView
    private lateinit var passwordInput: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)

        mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_UNLOCK_AND_LIST
        targetUri = intent.getStringExtra(EXTRA_TARGET_URI).orEmpty()
        itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        usernameIds = IntentCompat.getParcelableArrayListExtra(
            intent,
            EXTRA_USERNAME_IDS,
            AutofillId::class.java,
        ) ?: arrayListOf()
        passwordIds = IntentCompat.getParcelableArrayListExtra(
            intent,
            EXTRA_PASSWORD_IDS,
            AutofillId::class.java,
        ) ?: arrayListOf()
        otpIds = IntentCompat.getParcelableArrayListExtra(
            intent,
            EXTRA_OTP_IDS,
            AutofillId::class.java,
        ) ?: arrayListOf()

        if (targetUri.isBlank()) {
            cancelAndFinish()
            return
        }

        // Fast path: if the vault is already unlocked and a specific item was selected,
        // reveal and return the dataset immediately without showing an unnecessary dialog.
        val existingGateway = VaultSessionManager.currentOrNull()
        if (mode == MODE_REVEAL_DATASET &&
            !itemId.isNullOrBlank() &&
            existingGateway != null &&
            !existingGateway.isLocked()
        ) {
            revealAndFinish(existingGateway, itemId!!)
            return
        }

        setContentView(buildUnlockDialogView())
    }

    override fun onDestroy() {
        if (::passwordInput.isInitialized) {
            passwordInput.text?.clear()
        }
        uiScope.cancel()
        super.onDestroy()
    }

    private fun buildUnlockDialogView(): View {
        val darkMode = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
            Configuration.UI_MODE_NIGHT_YES
        val palette = CipharxTokens.palette(dark = darkMode, highContrast = false)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.surface.toInt())
            setPadding(dp(20), dp(20), dp(20), dp(20))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }

        val titleView = TextView(this).apply {
            text = getString(R.string.autofill_unlock_title)
            setTextColor(palette.text.toInt())
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
        }
        root.addView(titleView)

        statusLabel = TextView(this).apply {
            text = targetUri
            setTextColor(palette.secondary.toInt())
            textSize = 13f
            setPadding(0, dp(6), 0, dp(12))
        }
        root.addView(statusLabel)

        passwordInput = EditText(this).apply {
            hint = getString(R.string.hint_master_password)
            setHintTextColor(palette.secondary.toInt())
            setTextColor(palette.text.toInt())
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            background = boxDrawable(palette.surfaceMuted.toInt(), palette.borderControl.toInt())
            setPadding(dp(12), dp(12), dp(12), dp(12))
            minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
        }
        root.addView(passwordInput)

        val unlockPwButton = Button(this).apply {
            text = getString(R.string.action_unlock_password)
            isAllCaps = false
            setTextColor(palette.primaryFg.toInt())
            background = boxDrawable(palette.primary.toInt(), palette.primary.toInt())
            minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
            layoutParams = buttonLayoutParams()
            setOnClickListener { unlockWithPasswordAndProceed() }
        }
        root.addView(unlockPwButton)

        val biometricProvider = CipharxAndroidBiometricProvider(applicationContext)
        if (biometricProvider.isAvailable()) {
            val unlockBioButton = Button(this).apply {
                text = getString(R.string.action_unlock_biometric)
                isAllCaps = false
                setTextColor(palette.text.toInt())
                background = boxDrawable(palette.surfaceMuted.toInt(), palette.borderControl.toInt())
                minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
                layoutParams = buttonLayoutParams()
                setOnClickListener { unlockWithBiometricAndProceed(biometricProvider) }
            }
            root.addView(unlockBioButton)
        }

        val cancelButton = Button(this).apply {
            text = getString(R.string.action_cancel)
            isAllCaps = false
            setTextColor(palette.secondary.toInt())
            background = boxDrawable(palette.surface.toInt(), palette.border.toInt())
            minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
            layoutParams = buttonLayoutParams()
            setOnClickListener { cancelAndFinish() }
        }
        root.addView(cancelButton)

        return root
    }

    private fun unlockWithPasswordAndProceed() {
        val password = passwordInput.text?.toString().orEmpty()
        passwordInput.text?.clear()
        if (password.isEmpty()) {
            statusLabel.text = "Enter your master password"
            return
        }
        uiScope.launch {
            val result = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) { gateway.unlockWithPassword(password) }
                gateway
            }
            result.onSuccess { gateway ->
                onVaultUnlocked(gateway)
            }.onFailure { err ->
                statusLabel.text = err.message ?: "Unlock failed"
            }
        }
    }

    private fun unlockWithBiometricAndProceed(provider: CipharxAndroidBiometricProvider) {
        val promptReason = getString(R.string.biometric_prompt_reason)
        uiScope.launch {
            val result = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) { gateway.unlockWithBiometric(promptReason, provider) }
                gateway
            }
            result.onSuccess { gateway ->
                onVaultUnlocked(gateway)
            }.onFailure { err ->
                statusLabel.text = err.message ?: "Biometric unlock failed"
            }
        }
    }

    private fun onVaultUnlocked(gateway: FfiVaultGateway) {
        val selectedItem = itemId
        if (mode == MODE_REVEAL_DATASET && !selectedItem.isNullOrBlank()) {
            revealAndFinish(gateway, selectedItem)
            return
        }

        uiScope.launch {
            val lookupResult = runCatching { gateway.lookupForUri(targetUri) }
            lookupResult.onSuccess { candidates ->
                if (candidates.isEmpty()) {
                    cancelAndFinish()
                } else if (candidates.size == 1) {
                    revealAndFinish(gateway, candidates.first().itemId)
                } else {
                    val response = buildCandidateListResponse(candidates)
                    val replyIntent = Intent().apply {
                        putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
                    }
                    setResult(Activity.RESULT_OK, replyIntent)
                    finish()
                }
            }.onFailure { err ->
                if (::statusLabel.isInitialized) {
                    statusLabel.text = err.message ?: "Credential lookup failed"
                } else {
                    cancelAndFinish()
                }
            }
        }
    }

    private fun revealAndFinish(gateway: FfiVaultGateway, selectedItemId: String) {
        uiScope.launch {
            val nowSecs = System.currentTimeMillis() / 1000L
            val revealResult = runCatching {
                gateway.revealCredential(selectedItemId, nowSecs)
            }
            revealResult.onSuccess { secret ->
                val datasetBuilder = Dataset.Builder()
                val presentation = RemoteViews(packageName, R.layout.item_autofill_dataset).apply {
                    setTextViewText(R.id.autofill_title, getString(R.string.app_name))
                    setTextViewText(R.id.autofill_subtitle, secret.username ?: targetUri)
                }

                var boundAny = false
                secret.username?.let { username ->
                    for (id in usernameIds) {
                        @Suppress("DEPRECATION")
                        datasetBuilder.setValue(id, AutofillValue.forText(username), presentation)
                        boundAny = true
                    }
                }
                secret.password?.let { password ->
                    for (id in passwordIds) {
                        @Suppress("DEPRECATION")
                        datasetBuilder.setValue(id, AutofillValue.forText(password), presentation)
                        boundAny = true
                    }
                }
                secret.totpCode?.let { totp ->
                    for (id in otpIds) {
                        @Suppress("DEPRECATION")
                        datasetBuilder.setValue(id, AutofillValue.forText(totp), presentation)
                        boundAny = true
                    }
                }

                if (!boundAny) {
                    cancelAndFinish()
                    return@onSuccess
                }

                val replyIntent = Intent().apply {
                    putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, datasetBuilder.build())
                }
                setResult(Activity.RESULT_OK, replyIntent)
                finish()
            }.onFailure {
                cancelAndFinish()
            }
        }
    }

    private fun buildCandidateListResponse(candidates: List<CredentialCandidate>): FillResponse {
        val builder = FillResponse.Builder()
        val allIds = usernameIds + passwordIds + otpIds
        for (candidate in candidates) {
            val title = candidate.title.ifBlank { candidate.primaryDomain ?: getString(R.string.app_name) }
            val subtitle = candidate.username ?: candidate.primaryDomain ?: targetUri
            val presentation = RemoteViews(packageName, R.layout.item_autofill_dataset).apply {
                setTextViewText(R.id.autofill_title, title)
                setTextViewText(R.id.autofill_subtitle, subtitle)
            }
            val itemIntent = createRevealDatasetIntent(
                context = this,
                itemId = candidate.itemId,
                targetUri = targetUri,
                usernameIds = usernameIds,
                passwordIds = passwordIds,
                otpIds = otpIds,
            )
            val pendingIntentFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT
            } else {
                PendingIntent.FLAG_CANCEL_CURRENT
            }
            val pendingIntent = PendingIntent.getActivity(
                this,
                requestCodeCounter.incrementAndGet(),
                itemIntent,
                pendingIntentFlags,
            )
            @Suppress("DEPRECATION")
            val datasetBuilder = Dataset.Builder(presentation)
                .setAuthentication(pendingIntent.intentSender)
            for (id in allIds) {
                @Suppress("DEPRECATION")
                datasetBuilder.setValue(id, AutofillValue.forText(""))
            }
            builder.addDataset(datasetBuilder.build())
        }
        return builder.build()
    }

    private fun cancelAndFinish() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics,
    ).toInt()

    private fun boxDrawable(fillColor: Int, strokeColor: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP,
                CipharxTokens.Metrics.radiusMd,
                resources.displayMetrics,
            )
            setColor(fillColor)
            setStroke(dp(1), strokeColor)
        }

    private fun buttonLayoutParams(): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT,
    ).apply { topMargin = dp(10) }

    companion object {
        private const val EXTRA_MODE = "com.basedatum.cipharx.autofill.MODE"
        private const val EXTRA_TARGET_URI = "com.basedatum.cipharx.autofill.TARGET_URI"
        private const val EXTRA_ITEM_ID = "com.basedatum.cipharx.autofill.ITEM_ID"
        private const val EXTRA_USERNAME_IDS = "com.basedatum.cipharx.autofill.USERNAME_IDS"
        private const val EXTRA_PASSWORD_IDS = "com.basedatum.cipharx.autofill.PASSWORD_IDS"
        private const val EXTRA_OTP_IDS = "com.basedatum.cipharx.autofill.OTP_IDS"

        private const val MODE_UNLOCK_AND_LIST = "unlock_and_list"
        private const val MODE_REVEAL_DATASET = "reveal_dataset"

        private val requestCodeCounter = AtomicInteger(5000)

        fun createUnlockIntent(
            context: Context,
            targetUri: String,
            usernameIds: ArrayList<AutofillId>,
            passwordIds: ArrayList<AutofillId>,
            otpIds: ArrayList<AutofillId>,
        ): Intent = Intent(context, AutofillAuthActivity::class.java).apply {
            putExtra(EXTRA_MODE, MODE_UNLOCK_AND_LIST)
            putExtra(EXTRA_TARGET_URI, targetUri)
            putParcelableArrayListExtra(EXTRA_USERNAME_IDS, usernameIds)
            putParcelableArrayListExtra(EXTRA_PASSWORD_IDS, passwordIds)
            putParcelableArrayListExtra(EXTRA_OTP_IDS, otpIds)
        }

        fun createRevealDatasetIntent(
            context: Context,
            itemId: String,
            targetUri: String,
            usernameIds: ArrayList<AutofillId>,
            passwordIds: ArrayList<AutofillId>,
            otpIds: ArrayList<AutofillId>,
        ): Intent = Intent(context, AutofillAuthActivity::class.java).apply {
            putExtra(EXTRA_MODE, MODE_REVEAL_DATASET)
            putExtra(EXTRA_ITEM_ID, itemId)
            putExtra(EXTRA_TARGET_URI, targetUri)
            putParcelableArrayListExtra(EXTRA_USERNAME_IDS, usernameIds)
            putParcelableArrayListExtra(EXTRA_PASSWORD_IDS, passwordIds)
            putParcelableArrayListExtra(EXTRA_OTP_IDS, otpIds)
        }
    }
}
