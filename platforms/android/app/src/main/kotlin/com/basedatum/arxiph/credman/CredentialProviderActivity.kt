// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph.credman

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.RequiresApi
import androidx.appcompat.app.AppCompatActivity
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.PendingIntentHandler
import com.basedatum.arxiph.adapters.ArxiphAndroidBiometricProvider
import com.basedatum.arxiph.R
import com.basedatum.arxiph.vault.AutofillDomainResolver
import com.basedatum.arxiph.vault.FfiVaultGateway
import com.basedatum.arxiph.vault.VaultItemDraft
import com.basedatum.arxiph.vault.VaultSessionManager
import com.basedatum.arxiph.tokens.ArxiphTokens
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * `FLAG_SECURE` Android 14+ (API 34+) activity handling Credential Manager `PendingIntent`
 * ceremonies dispatched by [ArxiphCredentialProviderService].
 *
 * All API 34+ `PendingIntentHandler` and `SigningInfo` calls are guarded behind runtime
 * `Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE` checks so the APK and
 * Robolectric tests execute cleanly on API 26–33 without `NoClassDefFoundError`/`VerifyError`.
 *
 * Executes:
 * - [ACTION_UNLOCK]: unlocks vault and returns populated `BeginGetCredentialResponse`.
 * - [ACTION_GET_PASSWORD]: reveals selected password credential (`revealCredential`).
 * - [ACTION_GET_PASSKEY]: signs WebAuthn assertion (`passkeyGetAssertion` or pre-hashed
 *   `passkeyGetAssertionWithClientDataHash`) and returns `GetCredentialResponse(PublicKeyCredential(...))`.
 * - [ACTION_CREATE_PASSKEY]: generates & persists synced WebAuthn passkey (`passkeyMakeCredential`
 *   or pre-hashed `passkeyMakeCredentialWithClientDataHash`, preferring post-quantum ML-DSA-65/44
 *   when advertised by the RP) and returns `CreatePublicKeyCredentialResponse`.
 * - [ACTION_CREATE_PASSWORD]: persists a new Login credential via `FfiVaultHandle.putItemDraft`.
 */
class CredentialProviderActivity : AppCompatActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private var actionKind: String = ACTION_UNLOCK
    private var selectedItemId: String? = null
    private var freshlyVerifiedUser: Boolean = false

    private lateinit var statusLabel: TextView
    private lateinit var passwordInput: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }

        actionKind = intent.getStringExtra(EXTRA_ACTION) ?: ACTION_UNLOCK
        selectedItemId = intent.getStringExtra(EXTRA_ITEM_ID)

        // Passkey ceremonies MUST always perform fresh user verification (never skip the auth
        // sheet on an already-unlocked session and falsely assert WebAuthn UV = 1).
        val requiresFreshUv = actionKind == ACTION_GET_PASSKEY || actionKind == ACTION_CREATE_PASSKEY
        val existingGateway = VaultSessionManager.currentOrNull()
        if (!requiresFreshUv &&
            actionKind != ACTION_UNLOCK &&
            existingGateway != null &&
            !existingGateway.isLocked()
        ) {
            executeCredentialAction(existingGateway)
            return
        }

        setContentView(buildAuthView())
    }

    override fun onDestroy() {
        if (::passwordInput.isInitialized) {
            passwordInput.text?.clear()
        }
        uiScope.cancel()
        super.onDestroy()
    }

    private fun buildAuthView(): View {
        val darkMode = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
            Configuration.UI_MODE_NIGHT_YES
        val palette = ArxiphTokens.palette(dark = darkMode, highContrast = false)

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
            text = getString(R.string.credman_unlock_title)
            setTextColor(palette.text.toInt())
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
        }
        root.addView(titleView)

        statusLabel = TextView(this).apply {
            text = getString(R.string.credential_provider_subtitle)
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
            minHeight = dp(ArxiphTokens.Metrics.touchTargetMin.toInt())
        }
        root.addView(passwordInput)

        val unlockPwButton = Button(this).apply {
            text = getString(R.string.action_unlock_password)
            isAllCaps = false
            setTextColor(palette.primaryFg.toInt())
            background = boxDrawable(palette.primary.toInt(), palette.primary.toInt())
            minHeight = dp(ArxiphTokens.Metrics.touchTargetMin.toInt())
            layoutParams = buttonLayoutParams()
            setOnClickListener { unlockWithPasswordAndProceed() }
        }
        root.addView(unlockPwButton)

        val biometricProvider = ArxiphAndroidBiometricProvider(this)
        if (biometricProvider.isAvailable()) {
            val unlockBioButton = Button(this).apply {
                text = getString(R.string.action_unlock_biometric)
                isAllCaps = false
                setTextColor(palette.text.toInt())
                background = boxDrawable(palette.surfaceMuted.toInt(), palette.borderControl.toInt())
                minHeight = dp(ArxiphTokens.Metrics.touchTargetMin.toInt())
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
            minHeight = dp(ArxiphTokens.Metrics.touchTargetMin.toInt())
            layoutParams = buttonLayoutParams()
            setOnClickListener { finishWithCancel() }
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
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) {
                    if (!gateway.isLocked()) {
                        gateway.lock()
                    }
                    gateway.unlockWithPassword(password)
                }
                gateway
            }
            outcome.onSuccess { gateway ->
                freshlyVerifiedUser = true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    executeCredentialAction(gateway)
                } else {
                    finishWithCancel()
                }
            }.onFailure { err ->
                statusLabel.text = err.message ?: "Unlock failed"
            }
        }
    }

    private fun unlockWithBiometricAndProceed(provider: ArxiphAndroidBiometricProvider) {
        val promptReason = getString(R.string.biometric_prompt_reason)
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) {
                    if (!gateway.isLocked()) {
                        gateway.lock()
                    }
                    gateway.unlockWithBiometric(promptReason, provider)
                }
                gateway
            }
            outcome.onSuccess { gateway ->
                freshlyVerifiedUser = true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    executeCredentialAction(gateway)
                } else {
                    finishWithCancel()
                }
            }.onFailure { err ->
                statusLabel.text = err.message ?: "Biometric unlock failed"
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun executeCredentialAction(gateway: FfiVaultGateway) {
        when (actionKind) {
            ACTION_UNLOCK -> handleBeginGetUnlock(gateway)
            ACTION_GET_PASSWORD -> handleGetPassword(gateway)
            ACTION_GET_PASSKEY -> handleGetPasskey(gateway)
            ACTION_CREATE_PASSKEY -> handleCreatePasskey(gateway)
            ACTION_CREATE_PASSWORD -> handleCreatePassword(gateway)
            else -> finishWithCancel()
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun handleCreatePassword(gateway: FfiVaultGateway) {
        val providerRequest = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val createRequest = providerRequest?.callingRequest as? CreatePasswordRequest
        if (providerRequest == null || createRequest == null) {
            finishWithCreateError(CreateCredentialUnknownException("Missing password creation request"))
            return
        }

        val username = createRequest.id.trim()
        val password = createRequest.password
        if (username.isEmpty() || password.isEmpty()) {
            finishWithCreateError(
                CreateCredentialUnknownException("Username and password must not be empty"),
            )
            return
        }

        val verifiedBrowserOrigin = ArxiphCredentialProviderService.extractVerifiedOriginOrNull(
            providerRequest.callingAppInfo,
        )
        val pkg = providerRequest.callingAppInfo.packageName
        val targetUri = verifiedBrowserOrigin ?: AutofillDomainResolver.resolveTargetUri(
            packageName = pkg,
            webDomain = null,
            webScheme = null,
        )
        val title = verifiedBrowserOrigin
            ?.removePrefix("https://")
            ?.removePrefix("http://")
            ?.substringBefore('/')
            ?.ifBlank { null }
            ?: pkg.substringAfterLast('.').ifBlank { pkg }.ifBlank { username }

        uiScope.launch {
            val outcome = runCatching {
                val draft = VaultItemDraft(
                    itemId = null,
                    itemType = "login",
                    title = title,
                    username = username,
                    password = password,
                    urls = listOfNotNull(targetUri),
                )
                gateway.putItemDraft(draft, nowMs = System.currentTimeMillis())
            }
            outcome.onSuccess {
                val resultIntent = Intent()
                PendingIntentHandler.setCreateCredentialResponse(
                    resultIntent,
                    CreatePasswordResponse(),
                )
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }.onFailure { err ->
                finishWithCreateError(
                    CreateCredentialUnknownException(err.message ?: "Failed to save password"),
                )
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun handleBeginGetUnlock(gateway: FfiVaultGateway) {
        val beginRequest = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
        if (beginRequest == null) {
            finishWithGetError(GetCredentialUnknownException("Missing BeginGetCredentialRequest"))
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                ArxiphCredentialProviderService.buildUnlockedGetResponse(
                    context = applicationContext,
                    gateway = gateway,
                    request = beginRequest,
                    nextRequestCode = { requestCodeCounter.incrementAndGet() },
                )
            }
            outcome.onSuccess { response ->
                val resultIntent = Intent()
                PendingIntentHandler.setBeginGetCredentialResponse(resultIntent, response)
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }.onFailure { err ->
                finishWithGetError(
                    GetCredentialUnknownException(err.message ?: "Failed to list Arxiph credentials"),
                )
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun handleGetPassword(gateway: FfiVaultGateway) {
        val providerRequest = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val itemId = selectedItemId
        if (providerRequest == null || itemId.isNullOrBlank()) {
            finishWithGetError(GetCredentialUnknownException("Missing password credential request"))
            return
        }
        val hasPasswordOption = providerRequest.credentialOptions.any { it is GetPasswordOption }
        if (!hasPasswordOption) {
            finishWithGetError(NoCredentialException("Request did not contain GetPasswordOption"))
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val nowSecs = System.currentTimeMillis() / 1000L
                gateway.revealCredential(itemId, nowSecs)
            }
            outcome.onSuccess { secret ->
                val username = secret.username
                val password = secret.password
                if (username.isNullOrEmpty() || password.isNullOrEmpty()) {
                    finishWithGetError(NoCredentialException("Selected vault item has no password"))
                    return@onSuccess
                }
                val response = GetCredentialResponse(PasswordCredential(username, password))
                val resultIntent = Intent()
                PendingIntentHandler.setGetCredentialResponse(resultIntent, response)
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }.onFailure { err ->
                finishWithGetError(
                    GetCredentialUnknownException(err.message ?: "Failed to reveal password"),
                )
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun handleGetPasskey(gateway: FfiVaultGateway) {
        val providerRequest = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        if (providerRequest == null) {
            finishWithGetError(GetCredentialUnknownException("Missing passkey assertion request"))
            return
        }
        val publicKeyOption = providerRequest.credentialOptions
            .filterIsInstance<GetPublicKeyCredentialOption>()
            .firstOrNull()
        if (publicKeyOption == null) {
            finishWithGetError(NoCredentialException("Request did not contain GetPublicKeyCredentialOption"))
            return
        }

        val verifiedBrowserOrigin = ArxiphCredentialProviderService.extractVerifiedOriginOrNull(
            providerRequest.callingAppInfo,
        )
        val preHashedClientData = publicKeyOption.clientDataHash

        uiScope.launch {
            val outcome = runCatching {
                val rpId = WebAuthnJsonCodec.extractRpId(publicKeyOption.requestJson)
                    ?: error("Missing or invalid rpId in passkey assertion request")
                val assertionOutput = if (verifiedBrowserOrigin != null) {
                    val canonicalOrigin = WebAuthnJsonCodec.resolveCanonicalOrigin(
                        rpId = rpId,
                        verifiedBrowserOrigin = verifiedBrowserOrigin,
                    )
                    if (preHashedClientData != null) {
                        val withHashInput = WebAuthnJsonCodec.parseAssertionWithHashRequest(
                            requestJson = publicKeyOption.requestJson,
                            resolvedOrigin = canonicalOrigin,
                            clientDataHash = preHashedClientData,
                            userVerified = freshlyVerifiedUser,
                        )
                        gateway.passkeyGetAssertionWithClientDataHash(withHashInput)
                    } else {
                        val assertionInput = WebAuthnJsonCodec.parseAssertionRequest(
                            requestJson = publicKeyOption.requestJson,
                            resolvedOrigin = canonicalOrigin,
                            userVerified = freshlyVerifiedUser,
                        )
                        gateway.passkeyGetAssertion(assertionInput)
                    }
                } else {
                    require(preHashedClientData == null) {
                        "Pre-hashed clientDataHash is only permitted for verified privileged browsers"
                    }
                    val verifiedDal = withContext(Dispatchers.IO) {
                        DigitalAssetLinksVerifier.verifyCallingApp(
                            rpId = rpId,
                            callingAppInfo = providerRequest.callingAppInfo,
                        )
                    } ?: error("Calling app failed Digital Asset Links verification for $rpId")
                    val nativeInput = WebAuthnJsonCodec.parseAssertionAndroidNativeRequest(
                        requestJson = publicKeyOption.requestJson,
                        dal = verifiedDal,
                        userVerified = freshlyVerifiedUser,
                    )
                    gateway.passkeyGetAssertionAndroidNative(nativeInput)
                }
                WebAuthnJsonCodec.encodeAssertionResponse(assertionOutput)
            }
            outcome.onSuccess { authResponseJson ->
                val response = GetCredentialResponse(PublicKeyCredential(authResponseJson))
                val resultIntent = Intent()
                PendingIntentHandler.setGetCredentialResponse(resultIntent, response)
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }.onFailure { err ->
                finishWithGetError(
                    GetCredentialUnknownException(err.message ?: "Passkey assertion failed"),
                )
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun handleCreatePasskey(gateway: FfiVaultGateway) {
        val providerRequest = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val createRequest = providerRequest?.callingRequest as? CreatePublicKeyCredentialRequest
        if (providerRequest == null || createRequest == null) {
            finishWithCreateError(CreateCredentialUnknownException("Missing passkey creation request"))
            return
        }

        val verifiedBrowserOrigin = ArxiphCredentialProviderService.extractVerifiedOriginOrNull(
            providerRequest.callingAppInfo,
        )
        val preHashedClientData = createRequest.clientDataHash

        uiScope.launch {
            val outcome = runCatching {
                val rpId = WebAuthnJsonCodec.extractRpId(createRequest.requestJson)
                    ?: error("Missing or invalid rp.id in passkey creation request")
                val createOutput = if (verifiedBrowserOrigin != null) {
                    val canonicalOrigin = WebAuthnJsonCodec.resolveCanonicalOrigin(
                        rpId = rpId,
                        verifiedBrowserOrigin = verifiedBrowserOrigin,
                    )
                    if (preHashedClientData != null) {
                        val withHashInput = WebAuthnJsonCodec.parseCreateWithHashRequest(
                            requestJson = createRequest.requestJson,
                            resolvedOrigin = canonicalOrigin,
                            clientDataHash = preHashedClientData,
                            userVerified = freshlyVerifiedUser,
                        )
                        gateway.passkeyMakeCredentialWithClientDataHash(
                            req = withHashInput,
                            nowMs = System.currentTimeMillis(),
                        )
                    } else {
                        val createInput = WebAuthnJsonCodec.parseCreateRequest(
                            requestJson = createRequest.requestJson,
                            resolvedOrigin = canonicalOrigin,
                            userVerified = freshlyVerifiedUser,
                        )
                        gateway.passkeyMakeCredential(
                            req = createInput,
                            nowMs = System.currentTimeMillis(),
                        )
                    }
                } else {
                    require(preHashedClientData == null) {
                        "Pre-hashed clientDataHash is only permitted for verified privileged browsers"
                    }
                    val verifiedDal = withContext(Dispatchers.IO) {
                        DigitalAssetLinksVerifier.verifyCallingApp(
                            rpId = rpId,
                            callingAppInfo = providerRequest.callingAppInfo,
                        )
                    } ?: error("Calling app failed Digital Asset Links verification for $rpId")
                    val nativeInput = WebAuthnJsonCodec.parseCreateAndroidNativeRequest(
                        requestJson = createRequest.requestJson,
                        dal = verifiedDal,
                        userVerified = freshlyVerifiedUser,
                    )
                    gateway.passkeyMakeCredentialAndroidNative(
                        req = nativeInput,
                        nowMs = System.currentTimeMillis(),
                    )
                }
                WebAuthnJsonCodec.encodeCreateResponse(createOutput)
            }
            outcome.onSuccess { registrationJson ->
                val response = CreatePublicKeyCredentialResponse(registrationJson)
                val resultIntent = Intent()
                PendingIntentHandler.setCreateCredentialResponse(resultIntent, response)
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }.onFailure { err ->
                finishWithCreateError(
                    CreateCredentialUnknownException(err.message ?: "Passkey creation failed"),
                )
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun finishWithGetError(exception: GetCredentialException) {
        val resultIntent = Intent()
        PendingIntentHandler.setGetCredentialException(resultIntent, exception)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun finishWithCreateError(exception: CreateCredentialException) {
        val resultIntent = Intent()
        PendingIntentHandler.setCreateCredentialException(resultIntent, exception)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private fun finishWithCancel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        val isCreate = actionKind == ACTION_CREATE_PASSKEY || actionKind == ACTION_CREATE_PASSWORD
        if (isCreate) {
            finishWithCreateError(CreateCredentialCancellationException("Cancelled by user"))
        } else {
            finishWithGetError(GetCredentialCancellationException("Cancelled by user"))
        }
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
                ArxiphTokens.Metrics.radiusMd,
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
        private const val EXTRA_ACTION = "com.basedatum.arxiph.credman.ACTION"
        private const val EXTRA_ITEM_ID = "com.basedatum.arxiph.credman.ITEM_ID"

        private const val ACTION_UNLOCK = "unlock"
        private const val ACTION_GET_PASSWORD = "get_password"
        private const val ACTION_GET_PASSKEY = "get_passkey"
        private const val ACTION_CREATE_PASSKEY = "create_passkey"
        private const val ACTION_CREATE_PASSWORD = "create_password"

        private val requestCodeCounter = AtomicInteger(20_000)

        fun createUnlockIntent(context: Context): Intent =
            Intent(context, CredentialProviderActivity::class.java).apply {
                putExtra(EXTRA_ACTION, ACTION_UNLOCK)
            }

        fun createGetPasswordIntent(context: Context, itemId: String): Intent =
            Intent(context, CredentialProviderActivity::class.java).apply {
                putExtra(EXTRA_ACTION, ACTION_GET_PASSWORD)
                putExtra(EXTRA_ITEM_ID, itemId)
            }

        fun createGetPasskeyIntent(context: Context, itemId: String): Intent =
            Intent(context, CredentialProviderActivity::class.java).apply {
                putExtra(EXTRA_ACTION, ACTION_GET_PASSKEY)
                putExtra(EXTRA_ITEM_ID, itemId)
            }

        fun createMakePasskeyIntent(context: Context): Intent =
            Intent(context, CredentialProviderActivity::class.java).apply {
                putExtra(EXTRA_ACTION, ACTION_CREATE_PASSKEY)
            }

        fun createSavePasswordIntent(context: Context): Intent =
            Intent(context, CredentialProviderActivity::class.java).apply {
                putExtra(EXTRA_ACTION, ACTION_CREATE_PASSWORD)
            }
    }
}
