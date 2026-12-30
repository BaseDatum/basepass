// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import com.basedatum.cipharx.vault.AutofillDomainResolver

/** Logical credential field role inferred from Android `AssistStructure` hints and metadata. */
enum class AutofillFieldKind {
    USERNAME,
    PASSWORD,
    OTP,
}

/**
 * Pure, framework-independent node descriptor allowing JVM unit tests to exercise field
 * classification without instantiating an Android [AssistStructure].
 */
data class AutofillNodeDescriptor(
    val autofillHints: List<String> = emptyList(),
    val htmlTag: String? = null,
    val htmlType: String? = null,
    val htmlAutocomplete: String? = null,
    val inputType: Int = 0,
    val hint: String? = null,
    val idEntry: String? = null,
    val isFocused: Boolean = false,
)

/** Extracted credentials from a submitted Android Autofill [AssistStructure] for `onSaveRequest` (`G08`). */
data class ExtractedSaveCredentials(
    val targetUri: String,
    val title: String,
    val username: String?,
    val password: String,
) {
    override fun toString(): String =
        "ExtractedSaveCredentials(targetUri=$targetUri, title=$title, username=$username, password=[REDACTED])"
}

/** Parsed autofill target metadata and classified fillable field IDs. */
data class ParsedAutofillForm<ID>(
    val packageName: String,
    val webDomain: String?,
    val webScheme: String?,
    val targetUri: String?,
    val usernameIds: List<ID>,
    val passwordIds: List<ID>,
    val otpIds: List<ID>,
) {
    val allFieldIds: List<ID>
        get() = usernameIds + passwordIds + otpIds

    val hasFillableFields: Boolean
        get() = usernameIds.isNotEmpty() || passwordIds.isNotEmpty() || otpIds.isNotEmpty()
}

/**
 * Pure-logic `AssistStructure` parser for [CipharxAutofillService].
 *
 * Delegates all URI/domain resolution to [AutofillDomainResolver.resolveTargetUri] so untrusted
 * native packages can never spoof a browser `webDomain`.
 */
object AssistStructureParser {

    private val USERNAME_HINTS: Set<String> = setOf(
        View.AUTOFILL_HINT_USERNAME.lowercase(),
        View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase(),
        "email",
        "username",
        "login",
        "user",
        "account",
        "newusername",
    )

    private val PASSWORD_HINTS: Set<String> = setOf(
        View.AUTOFILL_HINT_PASSWORD.lowercase(),
        "password",
        "newpassword",
        "current-password",
        "new-password",
    )

    private val OTP_HINTS: Set<String> = setOf(
        "onetimecode",
        "one-time-code",
        "smsotpcode",
        "2faappotpcode",
        "totp",
        "otp",
    )

    /** Classify a single editable field descriptor into a credential role, or `null` if unrelated. */
    fun classifyField(node: AutofillNodeDescriptor): AutofillFieldKind? {
        // 1. Explicit Android autofill hints have highest precedence.
        for (rawHint in node.autofillHints) {
            val h = rawHint.trim().lowercase()
            when {
                h in OTP_HINTS -> return AutofillFieldKind.OTP
                h in PASSWORD_HINTS -> return AutofillFieldKind.PASSWORD
                h in USERNAME_HINTS -> return AutofillFieldKind.USERNAME
            }
        }

        // 2. HTML attributes exposed by Chromium/Gecko WebViews & browsers.
        val autocomplete = node.htmlAutocomplete?.trim()?.lowercase()
        if (!autocomplete.isNullOrEmpty()) {
            val tokens = autocomplete.split(Regex("\\s+"))
            when {
                tokens.any { it == "one-time-code" } -> return AutofillFieldKind.OTP
                tokens.any { it == "current-password" || it == "new-password" } ->
                    return AutofillFieldKind.PASSWORD
                tokens.any { it == "username" || it == "email" } ->
                    return AutofillFieldKind.USERNAME
            }
        }

        val htmlType = node.htmlType?.trim()?.lowercase()
        if (htmlType == "password") {
            return AutofillFieldKind.PASSWORD
        }
        if (htmlType == "email") {
            return AutofillFieldKind.USERNAME
        }

        // 3. Android InputType password variation flags.
        if (isPasswordInputType(node.inputType)) {
            return AutofillFieldKind.PASSWORD
        }

        // 4. Conservative view hint / resource idEntry matching.
        val label = listOfNotNull(node.idEntry, node.hint)
            .joinToString(" ")
            .lowercase()
        if (label.isNotEmpty()) {
            if (label.contains("otp") ||
                label.contains("totp") ||
                label.contains("2fa") ||
                label.contains("verification_code") ||
                label.contains("verification code") ||
                label.contains("one-time")
            ) {
                return AutofillFieldKind.OTP
            }
            if (label.contains("password") || label.contains("passcode") || label.contains("passwd")) {
                return AutofillFieldKind.PASSWORD
            }
            if (label.contains("username") ||
                label.contains("user_name") ||
                label.contains("email") ||
                label.contains("e-mail") ||
                label.contains("login_id") ||
                label.contains("account_id")
            ) {
                return AutofillFieldKind.USERNAME
            }
        }

        // 5. Fallback for explicit email input type.
        val textVariation = node.inputType and InputType.TYPE_MASK_VARIATION
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        if (inputClass == InputType.TYPE_CLASS_TEXT &&
            (textVariation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                textVariation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)
        ) {
            return AutofillFieldKind.USERNAME
        }

        return null
    }

    /** Parse a live Android [AssistStructure] iteratively without unbounded recursion. */
    fun parse(structure: AssistStructure): ParsedAutofillForm<AutofillId> {
        val packageName = structure.activityComponent?.packageName.orEmpty()
        var discoveredDomain: String? = null
        var discoveredScheme: String? = null
        val usernameIds = mutableListOf<AutofillId>()
        val passwordIds = mutableListOf<AutofillId>()
        val otpIds = mutableListOf<AutofillId>()

        val stack = ArrayDeque<AssistStructure.ViewNode>()
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            if (root != null) {
                stack.addLast(root)
            }
        }

        while (stack.isNotEmpty()) {
            val node = stack.removeLast()

            if (discoveredDomain == null) {
                val nodeDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
                if (nodeDomain != null) {
                    discoveredDomain = nodeDomain
                    discoveredScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        node.webScheme?.trim()?.takeIf { it.isNotEmpty() }
                    } else {
                        null
                    }
                }
            }

            val autofillId = node.autofillId
            if (autofillId != null && node.visibility == View.VISIBLE) {
                val descriptor = toDescriptor(node)
                when (classifyField(descriptor)) {
                    AutofillFieldKind.USERNAME -> usernameIds.add(autofillId)
                    AutofillFieldKind.PASSWORD -> passwordIds.add(autofillId)
                    AutofillFieldKind.OTP -> otpIds.add(autofillId)
                    null -> Unit
                }
            }

            for (childIndex in node.childCount - 1 downTo 0) {
                stack.addLast(node.getChildAt(childIndex))
            }
        }

        val targetUri = AutofillDomainResolver.resolveTargetUri(
            packageName = packageName,
            webDomain = discoveredDomain,
            webScheme = discoveredScheme,
        )

        return ParsedAutofillForm(
            packageName = packageName,
            webDomain = discoveredDomain,
            webScheme = discoveredScheme,
            targetUri = targetUri,
            usernameIds = usernameIds.distinct(),
            passwordIds = passwordIds.distinct(),
            otpIds = otpIds.distinct(),
        )
    }

    /**
     * Extract submitted username and password values from an `onSaveRequest` [AssistStructure].
     *
     * Returns `null` when the target URI cannot be verified or no non-empty password was entered.
     */
    fun extractSubmittedCredentials(structure: AssistStructure): ExtractedSaveCredentials? {
        val packageName = structure.activityComponent?.packageName.orEmpty()
        var discoveredDomain: String? = null
        var discoveredScheme: String? = null
        var username: String? = null
        var password: String? = null

        val stack = ArrayDeque<AssistStructure.ViewNode>()
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            if (root != null) {
                stack.addLast(root)
            }
        }

        while (stack.isNotEmpty()) {
            val node = stack.removeLast()

            if (discoveredDomain == null) {
                val nodeDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
                if (nodeDomain != null) {
                    discoveredDomain = nodeDomain
                    discoveredScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        node.webScheme?.trim()?.takeIf { it.isNotEmpty() }
                    } else {
                        null
                    }
                }
            }

            if (node.visibility == View.VISIBLE) {
                val textValue = extractNodeText(node)
                if (!textValue.isNullOrEmpty()) {
                    when (classifyField(toDescriptor(node))) {
                        AutofillFieldKind.USERNAME -> if (username == null) {
                            username = textValue.trim().takeIf { it.isNotEmpty() }
                        }
                        AutofillFieldKind.PASSWORD -> if (password == null) {
                            password = textValue
                        }
                        AutofillFieldKind.OTP, null -> Unit
                    }
                }
            }

            for (childIndex in node.childCount - 1 downTo 0) {
                stack.addLast(node.getChildAt(childIndex))
            }
        }

        val targetUri = AutofillDomainResolver.resolveTargetUri(
            packageName = packageName,
            webDomain = discoveredDomain,
            webScheme = discoveredScheme,
        ) ?: return null
        val resolvedPassword = password?.takeIf { it.isNotEmpty() } ?: return null
        val title = discoveredDomain?.takeIf { it.isNotBlank() }
            ?: packageName.substringAfterLast('.').ifBlank { packageName }.ifBlank { "Saved Login" }

        return ExtractedSaveCredentials(
            targetUri = targetUri,
            title = title,
            username = username,
            password = resolvedPassword,
        )
    }

    private fun extractNodeText(node: AssistStructure.ViewNode): String? {
        val autofillText = node.autofillValue
            ?.takeIf { it.isText }
            ?.textValue
            ?.toString()
        if (!autofillText.isNullOrEmpty()) {
            return autofillText
        }
        return node.text?.toString()?.takeIf { it.isNotEmpty() }
    }

    private fun toDescriptor(node: AssistStructure.ViewNode): AutofillNodeDescriptor {
        val htmlInfo = node.htmlInfo
        var htmlType: String? = null
        var htmlAutocomplete: String? = null
        htmlInfo?.attributes?.forEach { pair ->
            when (pair.first?.lowercase()) {
                "type" -> htmlType = pair.second
                "autocomplete" -> htmlAutocomplete = pair.second
            }
        }
        return AutofillNodeDescriptor(
            autofillHints = node.autofillHints?.toList().orEmpty(),
            htmlTag = htmlInfo?.tag,
            htmlType = htmlType,
            htmlAutocomplete = htmlAutocomplete,
            inputType = node.inputType,
            hint = node.hint,
            idEntry = node.idEntry,
            isFocused = node.isFocused,
        )
    }

    private fun isPasswordInputType(inputType: Int): Boolean {
        val inputClass = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        return when (inputClass) {
            InputType.TYPE_CLASS_TEXT ->
                variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            InputType.TYPE_CLASS_NUMBER ->
                variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
            else -> false
        }
    }
}
