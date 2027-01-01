// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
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
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.basedatum.arxiph.adapters.ArxiphAndroidBiometricProvider
import com.basedatum.arxiph.adapters.ArxiphAndroidPasskeyAuthenticator
import com.basedatum.arxiph.ffi.AndroidKeystoreInit
import com.basedatum.arxiph.ffi.FfiInviteScanner
import com.basedatum.arxiph.ffi.FfiVirtualDeviceAccess
import com.basedatum.arxiph.ffi.FfiVirtualDeviceStatus
import com.basedatum.arxiph.scan.InviteScanSessionHolder
import com.basedatum.arxiph.scan.InviteScannerActivity
import com.basedatum.arxiph.tokens.ArxiphPalette
import com.basedatum.arxiph.tokens.ArxiphTokens
import com.basedatum.arxiph.vault.FfiVaultGateway
import com.basedatum.arxiph.vault.RevealedCredential
import com.basedatum.arxiph.vault.VaultItemDraft
import com.basedatum.arxiph.vault.VaultItemSummary
import com.basedatum.arxiph.vault.VaultSessionManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Arxiph Android host activity (`com.basedatum.arxiph.MainActivity`; `G08`, Seam §4.7).
 *
 * Security invariants enforced unconditionally:
 * - Applies `WindowManager.LayoutParams.FLAG_SECURE` before `setContentView` to block screenshots,
 *   screen recording, and Android recents thumbnails.
 * - Passes Activity `this` (never stripped `applicationContext`) into [ArxiphAndroidBiometricProvider].
 * - Locks the active vault immediately in [onStop] whenever leaving the foreground.
 * - Clears password input buffers immediately after submission, marks copied secrets sensitive
 *   (`EXTRA_IS_SENSITIVE`), and schedules 30-second clipboard auto-clear.
 * - Never writes passwords, TOTP codes, or vault secrets to `android.util.Log`.
 * - Styled exclusively with canonical Faience design tokens from read-only [ArxiphTokens]
 *   (zero raw hex colours), pairing status indicators with both icon and text (WCAG 1.4.1).
 */
class MainActivity : AppCompatActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val clipboardHandler = Handler(Looper.getMainLooper())
    private var pendingClipboardClear: Runnable? = null
    private val runeBridge: RuneHostBridge = DefaultRuneHostBridge

    private lateinit var activePalette: ArxiphPalette
    private lateinit var statusIconView: ImageView
    private lateinit var statusTextView: TextView
    private lateinit var detailTextView: TextView
    private lateinit var passwordInput: EditText
    private lateinit var newPasswordInput: EditText
    private lateinit var lookupUriInput: EditText
    private lateinit var lookupResultsView: TextView
    private lateinit var itemsListContainer: LinearLayout
    private lateinit var selectedItemView: TextView
    private lateinit var itemTitleInput: EditText
    private lateinit var itemUsernameInput: EditText
    private lateinit var itemPasswordInput: EditText
    private lateinit var itemUrlInput: EditText
    private lateinit var itemTotpInput: EditText
    private lateinit var inviteInput: EditText
    private lateinit var syncStatusView: TextView
    private lateinit var vdStatusView: TextView
    private lateinit var vdNoticeView: TextView
    private lateinit var vdSignInGroup: LinearLayout
    private lateinit var vdEmailInput: EditText
    private lateinit var vdCodeInput: EditText
    private lateinit var vdSignOutButton: Button
    private var vdPendingOtpId: String? = null
    private var vdConnectedThisUnlock = false

    private lateinit var unlockButton: Button
    private lateinit var configurePasswordButton: Button
    private lateinit var biometricButton: Button
    private lateinit var passkeyPrfButton: Button
    private lateinit var lockButton: Button
    private lateinit var lookupButton: Button
    private lateinit var saveItemButton: Button
    private lateinit var generatePasswordButton: Button
    private lateinit var revealSelectedButton: Button
    private lateinit var copySelectedPasswordButton: Button
    private lateinit var copySelectedTotpButton: Button
    private lateinit var deleteSelectedButton: Button

    private var currentItems: List<VaultItemSummary> = emptyList()
    private var selectedItemId: String? = null
    private var revealedSecret: RevealedCredential? = null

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
        activePalette = ArxiphTokens.palette(dark = darkMode, highContrast = false)
        setContentView(buildFaienceHostView(activePalette))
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
        pendingClipboardClear?.let { clipboardHandler.removeCallbacks(it) }
        clearSensitiveInputs()
        uiScope.cancel()
        super.onDestroy()
    }

    private fun isNightModeEnabled(): Boolean {
        val uiMode = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        return uiMode == Configuration.UI_MODE_NIGHT_YES
    }

    private fun clearSensitiveInputs() {
        revealedSecret = null
        if (::passwordInput.isInitialized) passwordInput.text?.clear()
        if (::newPasswordInput.isInitialized) newPasswordInput.text?.clear()
        if (::itemPasswordInput.isInitialized) itemPasswordInput.text?.clear()
        if (::itemTotpInput.isInitialized) itemTotpInput.text?.clear()
        if (::selectedItemView.isInitialized) selectedItemView.text = ""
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

    private fun buildFaienceHostView(palette: ArxiphPalette): View {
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
            id = R.id.arxiph_lock_root
            tag = "arxiph_lock_root"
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
            setImageDrawable(ContextCompat.getDrawable(this@MainActivity, R.drawable.ic_arxiph_mark))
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
            text = "Private Base Post-Quantum Vault"
            setTextColor(secondaryColor)
            textSize = 13f
        }
        titleCol.addView(brandTitle)
        titleCol.addView(brandSubtitle)
        headerRow.addView(markIcon)
        headerRow.addView(titleCol)
        root.addView(headerRow)

        // Status card (paired icon + text, WCAG 1.4.1).
        val statusCard = cardContainer(surfaceColor, borderColor, topMarginDp = 18)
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
            id = R.id.arxiph_status_text
            tag = "arxiph_status_text"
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

        // Unlock & Security card.
        val unlockCard = cardContainer(surfaceColor, borderColor, topMarginDp = 14)
        passwordInput = styledEditText(
            hintText = getString(R.string.hint_master_password),
            isPassword = true,
            palette = palette,
        ).apply {
            id = R.id.arxiph_password_input
            tag = "arxiph_password_input"
            contentDescription = "arxiph_password_input"
        }
        unlockCard.addView(passwordInput)

        unlockButton = styledButton(
            label = getString(R.string.action_unlock_password),
            bgColor = primaryColor,
            fgColor = primaryFgColor,
            strokeColor = primaryColor,
        ) { performPasswordUnlock() }.apply {
            id = R.id.arxiph_unlock_button
            tag = "arxiph_unlock_button"
            contentDescription = "arxiph_unlock_button"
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

        unlockCard.addView(
            styledButton(
                label = "Enable Biometric Unlock",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performEnrollBiometric() },
        )
        unlockCard.addView(
            styledButton(
                label = "Remove Biometric Unlock",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performRemoveBiometric() },
        )
        unlockCard.addView(
            styledButton(
                label = "Enroll Passkey PRF Unlock",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performEnrollPasskeyPrf() },
        )

        newPasswordInput = styledEditText(
            hintText = "New master password (for password change)",
            isPassword = true,
            palette = palette,
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) }
        }
        unlockCard.addView(newPasswordInput)
        unlockCard.addView(
            styledButton(
                label = "Change Master Password",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performChangeMasterPassword() },
        )

        lockButton = styledButton(
            label = getString(R.string.action_lock_vault),
            bgColor = surfaceMutedColor,
            fgColor = palette.danger.toInt(),
            strokeColor = palette.danger.toInt(),
        ) {
            VaultSessionManager.lockIfOpen()
            clearSensitiveInputs()
            currentItems = emptyList()
            selectedItemId = null
            renderItemList()
            lookupResultsView.text = ""
            refreshVaultStatus("Vault locked; keys evicted from memory")
        }
        unlockCard.addView(lockButton)
        root.addView(unlockCard)

        // Vault items list & search card (§4.7 listItems / searchItems / revealCredential / generateTotp).
        val lookupCard = cardContainer(surfaceColor, borderColor, topMarginDp = 14)
        lookupCard.addView(sectionHeading("Vault Items & Search", textColor))

        lookupUriInput = styledEditText(
            hintText = getString(R.string.hint_lookup_uri),
            isPassword = false,
            palette = palette,
        )
        lookupCard.addView(lookupUriInput)

        lookupButton = styledButton(
            label = "Search Vault Items",
            bgColor = primaryColor,
            fgColor = primaryFgColor,
            strokeColor = primaryColor,
        ) { performVaultSearchOrList() }
        lookupCard.addView(lookupButton)

        lookupResultsView = TextView(this).apply {
            setTextColor(secondaryColor)
            textSize = 13f
            setPadding(0, dp(8), 0, dp(4))
        }
        lookupCard.addView(lookupResultsView)

        itemsListContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        lookupCard.addView(itemsListContainer)

        selectedItemView = TextView(this).apply {
            setTextColor(textColor)
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(10), 0, dp(4))
        }
        lookupCard.addView(selectedItemView)

        revealSelectedButton = styledButton(
            label = "Reveal Selected Item & TOTP",
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performRevealSelected() }
        lookupCard.addView(revealSelectedButton)

        copySelectedPasswordButton = styledButton(
            label = "Copy Password (Sensitive, 30s)",
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) {
            revealedSecret?.password?.let { copySensitiveSecret(it, "Password") }
                ?: refreshVaultStatus("Reveal an item first before copying password")
        }
        lookupCard.addView(copySelectedPasswordButton)

        copySelectedTotpButton = styledButton(
            label = "Copy Live TOTP Code (30s)",
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performCopyLiveTotp() }
        lookupCard.addView(copySelectedTotpButton)

        deleteSelectedButton = styledButton(
            label = "Move Selected Item to Trash",
            bgColor = surfaceMutedColor,
            fgColor = palette.danger.toInt(),
            strokeColor = palette.danger.toInt(),
        ) { performDeleteSelected(permanent = false) }
        lookupCard.addView(deleteSelectedButton)
        root.addView(lookupCard)

        // Create / Edit Login Item + Generator card (§4.7 putItemDraft / generatePasswordMobile).
        val editorCard = cardContainer(surfaceColor, borderColor, topMarginDp = 14)
        editorCard.addView(sectionHeading("Add / Update Login Item", textColor))
        itemTitleInput = styledEditText("Title (e.g. GitHub)", isPassword = false, palette = palette)
        itemUsernameInput = styledEditText("Username or Email", isPassword = false, palette = palette)
        itemPasswordInput = styledEditText("Password", isPassword = true, palette = palette)
        itemUrlInput = styledEditText("Website URL (https://...)", isPassword = false, palette = palette)
        itemTotpInput = styledEditText("TOTP otpauth:// URI or Base32 (optional)", isPassword = false, palette = palette)
        listOf(itemTitleInput, itemUsernameInput, itemPasswordInput, itemUrlInput, itemTotpInput).forEach { field ->
            field.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) }
            editorCard.addView(field)
        }
        generatePasswordButton = styledButton(
            label = "Generate Strong Password (24 chars)",
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performGeneratePassword() }
        editorCard.addView(generatePasswordButton)

        saveItemButton = styledButton(
            label = "Save Item to Vault",
            bgColor = primaryColor,
            fgColor = primaryFgColor,
            strokeColor = primaryColor,
        ) { performSaveItemDraft() }
        editorCard.addView(saveItemButton)
        root.addView(editorCard)

        // Sync & Device Linking card (§4.7 syncStatus / syncForAtMostMs / createDeviceInvite / joinMobile).
        val syncCard = cardContainer(surfaceColor, borderColor, topMarginDp = 14)
        syncCard.addView(sectionHeading("Private Base Sync & Device Linking", textColor))
        syncStatusView = TextView(this).apply {
            setTextColor(secondaryColor)
            textSize = 13f
            setPadding(0, dp(6), 0, dp(6))
        }
        syncCard.addView(syncStatusView)
        syncCard.addView(
            styledButton(
                label = "Run Bounded Sync Now (25s budget)",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performBoundedSync() },
        )
        syncCard.addView(
            styledButton(
                label = "Create Single-Use Device Invite",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performCreateDeviceInvite() },
        )
        syncCard.addView(
            styledButton(
                label = "Scan Device Invite",
                bgColor = primaryColor,
                fgColor = primaryFgColor,
                strokeColor = primaryColor,
            ) { scanInviteLauncher.launch(Intent(this, InviteScannerActivity::class.java)) },
        )
        inviteInput = styledEditText("Paste device invite token to join", isPassword = false, palette = palette).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) }
        }
        syncCard.addView(inviteInput)
        syncCard.addView(
            styledButton(
                label = "Paste Invite from Clipboard",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { pasteInviteFromClipboard() },
        )
        syncCard.addView(
            styledButton(
                label = "Join Existing Vault with Invite",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performJoinWithInvite() },
        )

        // Optional hosted Virtual Device: sign-in is offered only here and never gates the vault.
        syncCard.addView(sectionHeading("Virtual Device", textColor))
        vdStatusView = TextView(this).apply {
            setTextColor(secondaryColor)
            textSize = 13f
            setPadding(0, dp(6), 0, dp(6))
            text = "Not set up"
        }
        syncCard.addView(vdStatusView)
        vdNoticeView = TextView(this).apply {
            setTextColor(secondaryColor)
            textSize = 12f
            setPadding(0, 0, 0, dp(6))
            text = runCatching { FfiVaultGateway.pricingNotice() }.getOrDefault("")
            visibility = View.GONE
        }
        syncCard.addView(vdNoticeView)
        vdSignInGroup = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        vdEmailInput = styledEditText("you@example.com", isPassword = false, palette = palette).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
        }
        vdSignInGroup.addView(vdEmailInput)
        vdSignInGroup.addView(
            styledButton(
                label = "Sign in with email",
                bgColor = primaryColor,
                fgColor = primaryFgColor,
                strokeColor = primaryColor,
            ) { performStartEmailSignIn() },
        )
        vdCodeInput = styledEditText("Code from your email", isPassword = true, palette = palette).apply {
            visibility = View.GONE
        }
        vdSignInGroup.addView(vdCodeInput)
        vdSignInGroup.addView(
            styledButton(
                label = "Verify code",
                bgColor = surfaceMutedColor,
                fgColor = textColor,
                strokeColor = borderControlColor,
            ) { performVerifyEmailSignIn() },
        )
        syncCard.addView(vdSignInGroup)
        vdSignOutButton = styledButton(
            label = "Sign out on this device",
            bgColor = surfaceMutedColor,
            fgColor = textColor,
            strokeColor = borderControlColor,
        ) { performHostedSignOut() }.apply { visibility = View.GONE }
        syncCard.addView(vdSignOutButton)
        root.addView(syncCard)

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

    private fun cardContainer(surfaceColor: Int, borderColor: Int, topMarginDp: Int): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBackground(surfaceColor, borderColor, ArxiphTokens.Metrics.radiusLg)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(topMarginDp) }
        }

    private fun sectionHeading(title: String, textColor: Int): TextView = TextView(this).apply {
        text = title
        setTextColor(textColor)
        textSize = 15f
        typeface = Typeface.DEFAULT_BOLD
    }

    private fun styledEditText(
        hintText: String,
        isPassword: Boolean,
        palette: ArxiphPalette,
    ): EditText = EditText(this).apply {
        hint = hintText
        setHintTextColor(palette.secondary.toInt())
        setTextColor(palette.text.toInt())
        inputType = if (isPassword) {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        } else {
            InputType.TYPE_CLASS_TEXT
        }
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        background = roundedBackground(
            palette.surfaceMuted.toInt(),
            palette.borderControl.toInt(),
            ArxiphTokens.Metrics.radiusMd,
        )
        setPadding(dp(12), dp(12), dp(12), dp(12))
        minHeight = dp(ArxiphTokens.Metrics.touchTargetMin.toInt())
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
        background = roundedBackground(bgColor, strokeColor, ArxiphTokens.Metrics.radiusMd)
        minHeight = dp(ArxiphTokens.Metrics.touchTargetMin.toInt())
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
        if (::lockButton.isInitialized) lockButton.isEnabled = !locked
        if (locked) vdConnectedThisUnlock = false
        if (::lookupUriInput.isInitialized) lookupUriInput.isEnabled = !locked
        if (::lookupButton.isInitialized) lookupButton.isEnabled = !locked
        if (::saveItemButton.isInitialized) saveItemButton.isEnabled = !locked
        if (::revealSelectedButton.isInitialized) revealSelectedButton.isEnabled = !locked
        if (::deleteSelectedButton.isInitialized) deleteSelectedButton.isEnabled = !locked

        val app = application as? ArxiphApplication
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
            "Offline shell mode (stage libarxiph_ffi.so via build-rust-android.sh)"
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
        refreshSyncSummaryLabel()
    }

    private fun refreshSyncSummaryLabel() {
        if (!::syncStatusView.isInitialized) return
        val gateway = VaultSessionManager.currentOrNull()
        if (gateway == null) {
            syncStatusView.text = "Vault not opened yet."
            return
        }
        val statusText = runCatching {
            val s = gateway.syncStatus()
            val parked = runCatching { gateway.parkStatusCount() }.getOrDefault(0L)
            "Peers: ${s.connectedPeers} · Synced: ${s.fullySynced} · Parked: ${s.parkedChanges} (locked: $parked)"
        }.getOrElse {
            val parked = runCatching { gateway.parkStatusCount() }.getOrDefault(0L)
            "Vault locked · Parked batches awaiting drain: $parked"
        }
        syncStatusView.text = statusText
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
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.unlockWithPassword(password) }
                gateway
            }
            outcome.onSuccess {
                refreshVaultStatus("Unlocked with master password")
                loadAllVaultItems()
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
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.configureMasterPasswordMobile(password) }
            }
            outcome.onSuccess {
                refreshVaultStatus("Configured mobile Argon2id (19 MiB, t=4, p=1) master password")
                loadAllVaultItems()
            }.onFailure { err ->
                refreshVaultStatus("Master password setup failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performChangeMasterPassword() {
        val current = passwordInput.text?.toString().orEmpty()
        val next = newPasswordInput.text?.toString().orEmpty()
        passwordInput.text?.clear()
        newPasswordInput.text?.clear()
        if (current.isEmpty() || next.isEmpty()) {
            refreshVaultStatus("Enter both current and new master passwords")
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.changeMasterPasswordMobile(current, next) }
            }
            outcome.onSuccess {
                refreshVaultStatus("Master password updated")
            }.onFailure { err ->
                refreshVaultStatus("Password change failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performEnrollBiometric() {
        val current = passwordInput.text?.toString().orEmpty()
        passwordInput.text?.clear()
        if (current.isEmpty()) {
            refreshVaultStatus("Enter current master password to enroll biometric unlock")
            return
        }
        // Pass Activity `this` (never applicationContext) so BiometricPrompt has a UI window token.
        val provider = ArxiphAndroidBiometricProvider(this)
        val promptReason = getString(R.string.biometric_prompt_reason)
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.configureBiometricMobile(current, promptReason, provider)
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Android biometric unlock enrolled")
            }.onFailure { err ->
                refreshVaultStatus("Biometric enroll failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performRemoveBiometric() {
        val provider = ArxiphAndroidBiometricProvider(this)
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.removeBiometricMobile(provider) }
            }
            outcome.onSuccess {
                refreshVaultStatus("Android biometric unlock removed")
            }.onFailure { err ->
                refreshVaultStatus("Biometric removal failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performBiometricUnlock() {
        // Pass Activity `this` so BiometricPrompt.Builder receives an Activity window context (G08).
        val provider = ArxiphAndroidBiometricProvider(this)
        val promptReason = getString(R.string.biometric_prompt_reason)
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.unlockWithBiometric(promptReason, provider) }
            }
            outcome.onSuccess {
                refreshVaultStatus("Unlocked with Android BiometricPrompt")
                loadAllVaultItems()
            }.onFailure { err ->
                refreshVaultStatus("Biometric unlock failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performEnrollPasskeyPrf() {
        val current = passwordInput.text?.toString()?.takeIf { it.isNotEmpty() }
        passwordInput.text?.clear()
        val authenticator = ArxiphAndroidPasskeyAuthenticator { this }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.enrollPasskeyPrf(
                        gateId = "android-passkey-prf",
                        displayName = "Arxiph Vault Passkey",
                        rpId = "arxiph.com",
                        authenticator = authenticator,
                        currentPassword = current,
                    )
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Passkey PRF unlock enrolled")
            }.onFailure { err ->
                refreshVaultStatus("Passkey PRF enroll failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performPasskeyPrfUnlock() {
        val authenticator = ArxiphAndroidPasskeyAuthenticator { this }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) {
                    gateway.unlockWithPasskeyPrf(
                        gateId = "android-passkey-prf",
                        displayName = "Arxiph Vault Passkey",
                        rpId = "arxiph.com",
                        authenticator = authenticator,
                    )
                }
            }
            outcome.onSuccess {
                refreshVaultStatus("Unlocked with WebAuthn Passkey PRF")
                loadAllVaultItems()
            }.onFailure { err ->
                refreshVaultStatus("Passkey PRF unlock failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun renderVirtualDevice(status: FfiVirtualDeviceStatus) {
        if (!::vdStatusView.isInitialized) return
        vdStatusView.text = "${status.headline}\n${status.detail}"
        val attached = status.access == FfiVirtualDeviceAccess.CONNECTED ||
            status.access == FfiVirtualDeviceAccess.GRACE_PERIOD
        vdNoticeView.visibility = if (status.offerSignIn || attached) View.VISIBLE else View.GONE
        vdSignInGroup.visibility = if (status.offerSignIn) View.VISIBLE else View.GONE
        vdSignOutButton.visibility = if (status.signedIn) View.VISIBLE else View.GONE
        if (!status.offerSignIn) {
            vdPendingOtpId = null
            vdCodeInput.text?.clear()
            vdCodeInput.visibility = View.GONE
        }
    }

    /** Connect the hosted Virtual Device after unlock; its absence is a status, never an error. */
    private fun connectVirtualDevice() {
        uiScope.launch {
            runCatching {
                VaultSessionManager.getOrOpenSynced(applicationContext).connectVirtualDevice()
            }.onSuccess { renderVirtualDevice(it) }
        }
    }

    private fun performStartEmailSignIn() {
        val email = vdEmailInput.text?.toString()?.trim().orEmpty()
        uiScope.launch {
            runCatching {
                VaultSessionManager.getOrOpenSynced(applicationContext).startEmailSignIn(email)
            }.onSuccess { otpId ->
                vdPendingOtpId = otpId
                vdCodeInput.visibility = View.VISIBLE
                vdStatusView.text = "We sent a code to $email."
            }.onFailure { err ->
                vdStatusView.text = "Couldn't send a code: ${err.message ?: err.javaClass.simpleName}"
            }
        }
    }

    private fun performVerifyEmailSignIn() {
        val otpId = vdPendingOtpId
        val code = vdCodeInput.text?.toString()?.trim().orEmpty()
        if (otpId == null) {
            vdStatusView.text = "Request a sign-in code first."
            return
        }
        uiScope.launch {
            runCatching {
                VaultSessionManager.getOrOpenSynced(applicationContext).verifyEmailSignIn(otpId, code)
            }.onSuccess { status ->
                renderVirtualDevice(status)
            }.onFailure { err ->
                vdStatusView.text = "Couldn't sign in: ${err.message ?: err.javaClass.simpleName}"
            }
        }
    }

    private fun performHostedSignOut() {
        uiScope.launch {
            runCatching {
                VaultSessionManager.getOrOpenSynced(applicationContext).signOutHosted()
            }.onSuccess { renderVirtualDevice(it) }
        }
    }

    private fun loadAllVaultItems() {
        if (!vdConnectedThisUnlock) {
            vdConnectedThisUnlock = true
            connectVirtualDevice()
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                gateway.listItems(includeTrashed = false)
            }
            outcome.onSuccess { items ->
                currentItems = items
                if (selectedItemId == null || items.none { it.itemId == selectedItemId }) {
                    selectedItemId = items.firstOrNull()?.itemId
                }
                lookupResultsView.text = "${items.size} vault item(s)"
                renderItemList()
            }
        }
    }

    private fun performVaultSearchOrList() {
        val query = lookupUriInput.text?.toString()?.trim().orEmpty()
        if (query.isEmpty()) {
            loadAllVaultItems()
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                gateway.searchItems(query = query, limit = 100)
            }
            outcome.onSuccess { items ->
                currentItems = items
                selectedItemId = items.firstOrNull()?.itemId
                revealedSecret = null
                selectedItemView.text = ""
                lookupResultsView.text = if (items.isEmpty()) {
                    "No matching items found."
                } else {
                    "Found ${items.size} matching item(s)."
                }
                renderItemList()
            }.onFailure { err ->
                lookupResultsView.text = "Search failed: ${err.message ?: err.javaClass.simpleName}"
            }
        }
    }

    private fun renderItemList() {
        if (!::itemsListContainer.isInitialized) return
        itemsListContainer.removeAllViews()
        for (item in currentItems) {
            val selected = item.itemId == selectedItemId
            val tags = buildList {
                if (item.hasPasskey) add("Passkey")
                if (item.hasTotp) add("TOTP")
            }.joinToString(", ")
            val subtitle = item.subtitle?.takeIf { it.isNotBlank() } ?: item.primaryDomain.orEmpty()
            val label = buildString {
                append(item.title)
                if (subtitle.isNotEmpty()) append(" · $subtitle")
                if (tags.isNotEmpty()) append(" [$tags]")
            }
            val row = styledButton(
                label = label,
                bgColor = if (selected) activePalette.primarySoft.toInt() else activePalette.surfaceMuted.toInt(),
                fgColor = activePalette.text.toInt(),
                strokeColor = if (selected) activePalette.primary.toInt() else activePalette.border.toInt(),
            ) {
                selectedItemId = item.itemId
                revealedSecret = null
                selectedItemView.text = "Selected: ${item.title} (tap Reveal to decrypt)"
                renderItemList()
            }
            itemsListContainer.addView(row)
        }
    }

    private fun performRevealSelected() {
        val itemId = selectedItemId ?: run {
            refreshVaultStatus("Select an item first")
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                gateway.revealCredential(itemId, System.currentTimeMillis() / 1000L)
            }
            outcome.onSuccess { secret ->
                revealedSecret = secret
                val lines = buildList {
                    secret.username?.let { add("Username: $it") }
                    secret.password?.let { add("Password: $it") }
                    secret.totpCode?.let { code ->
                        val rem = secret.totpRemainingSecs ?: 30
                        add("TOTP: $code (${rem}s remaining)")
                    }
                }
                selectedItemView.text = if (lines.isEmpty()) "No secret fields on this item." else lines.joinToString("\n")
            }.onFailure { err ->
                refreshVaultStatus("Reveal failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performCopyLiveTotp() {
        val itemId = selectedItemId ?: run {
            refreshVaultStatus("Select an item first")
            return
        }
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                gateway.generateTotp(itemId, System.currentTimeMillis() / 1000L)
            }
            outcome.onSuccess { totp ->
                copySensitiveSecret(totp.code, "TOTP (${totp.remainingSecs}s)")
            }.onFailure { err ->
                refreshVaultStatus("TOTP unavailable: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performDeleteSelected(permanent: Boolean) {
        val itemId = selectedItemId ?: return
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                gateway.deleteItem(itemId, permanent = permanent)
            }
            outcome.onSuccess {
                revealedSecret = null
                selectedItemId = null
                selectedItemView.text = ""
                refreshVaultStatus(if (permanent) "Item deleted" else "Item moved to Trash")
                loadAllVaultItems()
            }.onFailure { err ->
                refreshVaultStatus("Delete failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performGeneratePassword() {
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.generatePasswordMobile(length = 24, symbols = true) }
            }
            outcome.onSuccess { generated ->
                itemPasswordInput.setText(generated)
                refreshVaultStatus("Generated 24-character password")
            }.onFailure { err ->
                refreshVaultStatus("Generator failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performSaveItemDraft() {
        val title = itemTitleInput.text?.toString()?.trim().orEmpty()
        if (title.isEmpty()) {
            refreshVaultStatus("Item title is required")
            return
        }
        val username = itemUsernameInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val password = itemPasswordInput.text?.toString()?.takeIf { it.isNotEmpty() }
        val url = itemUrlInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val totp = itemTotpInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }

        itemPasswordInput.text?.clear()
        itemTotpInput.text?.clear()

        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                val draft = VaultItemDraft(
                    itemId = null,
                    itemType = "login",
                    title = title,
                    username = username,
                    password = password,
                    urls = listOfNotNull(url),
                    totpUri = totp,
                )
                gateway.putItemDraft(draft)
            }
            outcome.onSuccess { saved ->
                itemTitleInput.text?.clear()
                itemUsernameInput.text?.clear()
                itemUrlInput.text?.clear()
                selectedItemId = saved.itemId
                refreshVaultStatus("Saved \"${saved.title}\"")
                loadAllVaultItems()
            }.onFailure { err ->
                refreshVaultStatus("Save failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performBoundedSync() {
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                gateway.syncForAtMostMs(25_000L)
            }
            outcome.onSuccess { report ->
                refreshVaultStatus(
                    "Sync finished (completed=${report.completed}, received=${report.recordsReceived}, sent=${report.recordsSent})",
                )
                if (!VaultSessionManager.isLocked()) {
                    loadAllVaultItems()
                }
            }.onFailure { err ->
                refreshVaultStatus("Sync failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun performCreateDeviceInvite() {
        uiScope.launch {
            val outcome = runCatching {
                val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
                withContext(Dispatchers.IO) { gateway.createDeviceInvite() }
            }
            outcome.onSuccess { invite ->
                copySensitiveSecret(invite, "Device invite")
            }.onFailure { err ->
                refreshVaultStatus("Invite failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    /** Camera scan result: the decrypted invite stays in-process (never in the result Intent). */
    private val scanInviteLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode != RESULT_OK) {
                refreshVaultStatus(InviteScanSessionHolder.lastFailure ?: "Invite scan cancelled")
                InviteScanSessionHolder.lastFailure = null
                return@registerForActivityResult
            }
            val invite = InviteScanSessionHolder.takeInvite()
            if (invite.isNullOrEmpty()) {
                refreshVaultStatus("Invite scan did not produce an invite")
                return@registerForActivityResult
            }
            joinWithInvite(invite)
        }

    private fun pasteInviteFromClipboard() {
        val clipboard = getSystemService(ClipboardManager::class.java)
        val text = clipboard?.primaryClip?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (text.isEmpty()) {
            refreshVaultStatus("The clipboard is empty")
            return
        }
        inviteInput.setText(text)
    }

    private fun performJoinWithInvite() {
        val pasted = inviteInput.text?.toString()?.trim().orEmpty()
        inviteInput.text?.clear()
        if (pasted.isEmpty()) {
            refreshVaultStatus("Paste a device invite token first")
            return
        }
        // Accept every form the desktop emits (raw token, privatebase-pair:// URI, ...).
        var reason: String? = null
        val invite = runCatching {
            val scanner = FfiInviteScanner(null)
            reason = scanner.submitPasted(pasted).message
            scanner.takeInvite()
        }.getOrNull()
        if (invite.isNullOrEmpty()) {
            // e.g. "This is a Wi-Fi pairing code, not a device invite."
            refreshVaultStatus(reason ?: "That is not a device invite")
            return
        }
        joinWithInvite(invite)
    }

    private fun joinWithInvite(invite: String) {
        uiScope.launch {
            val outcome = runCatching {
                VaultSessionManager.joinWithInvite(applicationContext, invite)
            }
            outcome.onSuccess {
                refreshVaultStatus("Joined existing Private Base vault")
                if (!VaultSessionManager.isLocked()) {
                    loadAllVaultItems()
                }
            }.onFailure { err ->
                refreshVaultStatus("Join failed: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun copySensitiveSecret(value: String, label: String) {
        val clipboard = getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(label, value).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        clipboard.setPrimaryClip(clip)
        pendingClipboardClear?.let { clipboardHandler.removeCallbacks(it) }
        val clearRunnable = Runnable {
            val current = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
            if (current == value) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        }
        pendingClipboardClear = clearRunnable
        clipboardHandler.postDelayed(clearRunnable, 30_000L)
        refreshVaultStatus("$label copied (sensitive, auto-clears in 30s)")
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
