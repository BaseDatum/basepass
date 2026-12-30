// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx

import android.content.Intent
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.basedatum.cipharx.adapters.CipharxAndroidBiometricProvider
import com.basedatum.cipharx.adapters.CipharxAndroidPasskeyAuthenticator
import com.basedatum.cipharx.vault.CredentialCandidate
import com.basedatum.cipharx.vault.FfiVaultGateway
import com.basedatum.cipharx.vault.VaultSessionManager
import com.basedatum.cipharx.tokens.CipharxPalette
import com.basedatum.cipharx.tokens.CipharxTokens
import com.basedatum.cipharx.ffi.AndroidKeystoreInit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * CiphArx Android host activity (`com.basedatum.cipharx.MainActivity`).
 *
 * Security invariants enforced unconditionally:
 * - Applies `WindowManager.LayoutParams.FLAG_SECURE` before `setContentView` to block screenshots,
 *   screen recording, and Android recents thumbnails.
 * - Locks the active vault immediately in [onStop] whenever leaving the foreground.
 * - Clears password input buffers immediately after unlock/configure submission.
 * - Never writes passwords, TOTP codes, or vault secrets to `android.util.Log`.
 * - Styled exclusively with canonical Faience design tokens from read-only [CipharxTokens],
 *   pairing every status indicator with both an icon and text label (WCAG 1.4.1).
 */
class MainActivity : AppCompatActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val runeBridge: RuneHostBridge = DefaultRuneHostBridge

    private lateinit var statusIconView: ImageView
    private lateinit var statusTextView: TextView
    private lateinit var detailTextView: TextView
    private lateinit var passwordInput: EditText
    private lateinit var lookupUriInput: EditText
    private lateinit var lookupResultsView: TextView
    private lateinit var unlockButton: Button
    private lateinit var configurePasswordButton: Button
    private lateinit var biometricButton: Button
    private lateinit var passkeyPrfButton: Button
    private lateinit var lockButton: Button
    private lateinit var lookupButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        // Hard privacy invariant: FLAG_SECURE MUST be set prior to inflating/attaching views.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)

        val runeView = runeBridge.createSurfaceViewOrNull(this)
        if (runeView != null) {
            setContentView(runeView)
            return
        }

        val darkMode = isNightModeEnabled()
        val palette = CipharxTokens.palette(dark = darkMode, highContrast = false)
        setContentView(buildFaienceHostView(palette))
        refreshVaultStatus()
    }

    override fun onResume() {
        super.onResume()
        refreshVaultStatus()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) {
            VaultSessionManager.lockIfOpen()
            clearSensitiveInputs()
        }
    }

    override fun onDestroy() {
        clearSensitiveInputs()
        uiScope.cancel()
        super.onDestroy()
    }

    private fun isNightModeEnabled(): Boolean {
        val uiMode = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        return uiMode == Configuration.UI_MODE_NIGHT_YES
    }

    private fun clearSensitiveInputs() {
        if (::passwordInput.isInitialized) {
            passwordInput.text?.clear()
        }
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics,
    ).toInt()

    private fun roundedBackground(fillColor: Int, strokeColor: Int, radiusDp: Float): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP,
                radiusDp,
                resources.displayMetrics,
            )
            setColor(fillColor)
            setStroke(dp(1), strokeColor)
        }

    private fun buildFaienceHostView(palette: CipharxPalette): View {
        val bgColor = palette.bg.toInt()
        val surfaceColor = palette.surface.toInt()
        val surfaceMutedColor = palette.surfaceMuted.toInt()
        val borderColor = palette.border.toInt()
        val borderControlColor = palette.borderControl.toInt()
        val textColor = palette.text.toInt()
        val secondaryColor = palette.secondary.toInt()
        val primaryColor = palette.primary.toInt()
        val primaryFgColor = palette.primaryFg.toInt()

        val scrollView = ScrollView(this).apply {
            setBackgroundColor(bgColor)
            isFillViewport = true
        }

        val root = LinearLayout(this).apply {
            id = R.id.cipharx_lock_root
            tag = "cipharx_lock_root"
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(32))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }

        // Brand header with Faience mark and wordmark.
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val markIcon = ImageView(this).apply {
            setImageDrawable(ContextCompat.getDrawable(this@MainActivity, R.drawable.ic_cipharx_mark))
            contentDescription = getString(R.string.app_name)
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(40))
        }
        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, 0, 0)
        }
        val brandTitle = TextView(this).apply {
            text = getString(R.string.app_name)
            setTextColor(textColor)
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
        }
        val brandSubtitle = TextView(this).apply {
            text = "Private Base Encrypted Vault"
            setTextColor(secondaryColor)
            textSize = 13f
        }
        titleCol.addView(brandTitle)
        titleCol.addView(brandSubtitle)
        headerRow.addView(markIcon)
        headerRow.addView(titleCol)
        root.addView(headerRow)

        // Status card (paired icon + text, WCAG 1.4.1).
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBackground(surfaceColor, borderColor, CipharxTokens.Metrics.radiusLg)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(18) }
        }
        val statusRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        statusIconView = ImageView(this).apply {
            setImageDrawable(ContextCompat.getDrawable(this@MainActivity, R.drawable.ic_lock))
            contentDescription = getString(R.string.status_locked)
            layoutParams = LinearLayout.LayoutParams(dp(22), dp(22))
        }
        statusTextView = TextView(this).apply {
            id = R.id.cipharx_status_text
            tag = "cipharx_status_text"
            text = getString(R.string.status_locked)
            setTextColor(textColor)
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setPadding(dp(10), 0, 0, 0)
        }
        statusRow.addView(statusIconView)
        statusRow.addView(statusTextView)
        statusCard.addView(statusRow)

        detailTextView = TextView(this).apply {
            setTextColor(secondaryColor)
            textSize = 13f
            setPadding(0, dp(8), 0, 0)
        }
        statusCard.addView(detailTextView)
        root.addView(statusCard)

        // Unlock & Master Password section.
        val unlockCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBackground(surfaceColor, borderColor, CipharxTokens.Metrics.radiusLg)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(14) }
        }

        passwordInput = EditText(this).apply {
            id = R.id.cipharx_password_input
            tag = "cipharx_password_input"
            contentDescription = "cipharx_password_input"
            hint = getString(R.string.hint_master_password)
            setHintTextColor(secondaryColor)
            setTextColor(textColor)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            background = roundedBackground(surfaceMutedColor, borderControlColor, CipharxTokens.Metrics.radiusMd)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
        }
        unlockCard.addView(passwordInput)

        unlockButton = styledButton(
            label = getString(R.string.action_unlock_password),
            bgColor = primaryColor,
            fgColor = primaryFgColor,
            strokeColor = primaryColor,
        ) { performPasswordUnlock() }.apply {
            id = R.id.cipharx_unlock_button
            tag = "cipharx_unlock_button"
            contentDescription = "cipharx_unlock_button"
        }
        unlockCard.addView(unlockButton)

        configurePasswordButton = styledButton(
            label = getString(R.string.action_configure_password),
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performConfigureMasterPassword() }
        unlockCard.addView(configurePasswordButton)

        biometricButton = styledButton(
            label = getString(R.string.action_unlock_biometric),
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performBiometricUnlock() }
        unlockCard.addView(biometricButton)

        passkeyPrfButton = styledButton(
            label = getString(R.string.action_unlock_passkey_prf),
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performPasskeyPrfUnlock() }
        unlockCard.addView(passkeyPrfButton)

        lockButton = styledButton(
            label = getString(R.string.action_lock_vault),
            bgColor = surfaceMutedColor,
            fgColor = palette.danger.toInt(),
            strokeColor = palette.danger.toInt(),
        ) {
            VaultSessionManager.lockIfOpen()
            clearSensitiveInputs()
            lookupResultsView.text = ""
            refreshVaultStatus("Vault locked; keys evicted from memory")
        }
        unlockCard.addView(lockButton)
        root.addView(unlockCard)

        // Quick URI lookup card (non-secret candidates only).
        val lookupCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBackground(surfaceColor, borderColor, CipharxTokens.Metrics.radiusLg)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(14) }
        }
        lookupUriInput = EditText(this).apply {
            hint = getString(R.string.hint_lookup_uri)
            setHintTextColor(secondaryColor)
            setTextColor(textColor)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            background = roundedBackground(surfaceMutedColor, borderControlColor, CipharxTokens.Metrics.radiusMd)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
        }
        lookupCard.addView(lookupUriInput)

        lookupButton = styledButton(
            label = getString(R.string.action_lookup_uri),
            bgColor = primaryColor,
            fgColor = primaryFgColor,
            strokeColor = primaryColor,
        ) { performUriLookup() }
        lookupCard.addView(lookupButton)

        lookupResultsView = TextView(this).apply {
            setTextColor(secondaryColor)
            textSize = 13f
            setPadding(0, dp(10), 0, 0)
        }
        lookupCard.addView(lookupResultsView)
        root.addView(lookupCard)

        // System Autofill & Credential Manager settings shortcut.
        val settingsButton = styledButton(
            label = getString(R.string.action_open_autofill_settings),
            bgColor = surfaceColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { openAutofillSettings() }
        root.addView(settingsButton)

        scrollView.addView(root)
        return scrollView
    }

    private fun styledButton(
        label: String,
        bgColor: Int,
        fgColor: Int,
        strokeColor: Int,
        onClick: () -> Unit,
    ): Button = Button(this).apply {
        text = label
        isAllCaps = false
        setTextColor(fgColor)
        background = roundedBackground(bgColor, strokeColor, CipharxTokens.Metrics.radiusMd)
        minHeight = dp(CipharxTokens.Metrics.touchTargetMin.toInt())
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(10) }
        setOnClickListener { onClick() }
    }

    private fun refreshVaultStatus(extraNote: String? = null) {
        if (!::statusTextView.isInitialized) return
        val locked = VaultSessionManager.isLocked()
        statusTextView.text = if (locked) {
            getString(R.string.status_locked)
        } else {
            getString(R.string.status_unlocked)
        }
        statusIconView.setImageDrawable(
            ContextCompat.getDrawable(
                this,
                if (locked) R.drawable.ic_lock else R.drawable.ic_lock_open,
            ),
        )
        statusIconView.contentDescription = statusTextView.text
        if (::lockButton.isInitialized) {
            lockButton.isEnabled = !locked
        }
        if (::lookupUriInput.isInitialized) {
            lookupUriInput.isEnabled = !locked
        }
        if (::lookupButton.isInitialized) {
            lookupButton.isEnabled = !locked
        }

        val app = application as? CipharxApplication
        val keystoreLabel = if (AndroidKeystoreInit.isInitialized()) {
            getString(R.string.status_keystore_ready)
        } else {
            app?.startupStatusNote ?: getString(R.string.status_keystore_unavailable)
        }

        val configSummary = if (AndroidKeystoreInit.isNativeLibraryLoaded()) {
            try {
                val cfg = FfiVaultGateway.clientConfig()
                "Private Base ${cfg.environment} (${cfg.region}) · FFI v${FfiVaultGateway.ffiVersion()}"
            } catch (_: Throwable) {
                "Private Base client config unavailable"
            }
        } else {
            "Offline shell mode (stage libcipharx_ffi.so via build-rust-android.sh)"
        }

        val lines = buildList {
            add(keystoreLabel)
            add(configSummary)
            add("Credential Manager API 34+: ${if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) "Active" else "AutofillService mode (API ${Build.VERSION.SDK_INT})"}")
            if (!extraNote.isNullOrBlank()) {
                add(extraNote)
            }
        }
        detailTextView.text = lines.joinToString("\n")
    }

    private fun performPasswordUnlock() {
        val password = passwordInput.text?.toString().orEmpty()
        passwordInput.text?.clear()
        if (password.isEmpty()) {
            refreshVaultStatus("Enter your master password to unlock")
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.unlockWithPassword(password)
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Unlocked with master password")
            }.onFailure { err ->
                refreshVaultStatus("Unlock failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performConfigureMasterPassword() {
        val password = passwordInput.text?.toString().orEmpty()
        passwordInput.text?.clear()
        if (password.isEmpty()) {
            refreshVaultStatus("Enter a master password to configure mobile 19 MiB Argon2id")
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.configureMasterPasswordMobile(password)
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Configured mobile Argon2id (19 MiB, t=4, p=1) master password")
            }.onFailure { err ->
                refreshVaultStatus("Master password setup failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performBiometricUnlock() {
        val provider = CipharxAndroidBiometricProvider(applicationContext)
        val promptReason = getString(R.string.biometric_prompt_reason)
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.unlockWithBiometric(promptReason, provider)
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Unlocked with Android BiometricPrompt")
            }.onFailure { err ->
                refreshVaultStatus("Biometric unlock failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performPasskeyPrfUnlock() {
        val authenticator = CipharxAndroidPasskeyAuthenticator { this }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.unlockWithPasskeyPrf(
                        gateId = "android-passkey-prf",
                        displayName = "CiphArx Vault Passkey",
                        rpId = "cipharx.com",
                        authenticator = authenticator,
                    )
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Unlocked with WebAuthn Passkey PRF")
            }.onFailure { err ->
                refreshVaultStatus("Passkey PRF unlock failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performUriLookup() {
        val queryUri = lookupUriInput.text?.toString()?.trim().orEmpty()
        if (queryUri.isEmpty()) {
            lookupResultsView.text = "Enter an https:// URI or androidapp:// package URI"
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpen(applicationContext)
                gateway.lookupForUri(queryUri)
            }
            outcome.onSuccess { matches ->
                lookupResultsView.text = formatCandidateSummary(matches)
            }.onFailure { err ->
                lookupResultsView.text = "Lookup failed: ${err.message ?: err.javaClass.simpleName}"
            }
        }
    }

    private fun formatCandidateSummary(matches: List<CredentialCandidate>): String {
        if (matches.isEmpty()) {
            return "No matching credentials found."
        }
        return matches.joinToString("\n") { item ->
            val tags = buildList {
                if (item.hasPasskey) add("Passkey")
                if (item.hasTotp) add("TOTP")
            }.joinToString(", ")
            val suffix = if (tags.isNotEmpty()) " [$tags]" else ""
            val account = item.username?.takeIf { it.isNotBlank() } ?: item.primaryDomain.orEmpty()
            "${item.title} (${account})$suffix"
        }
    }

    private fun openAutofillSettings() {
        val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
            data = Uri.parse("package:$packageName")
        }
        if (intent.resolveActivity(packageManager) != null) {
            startActivity(intent)
        } else {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }
}
