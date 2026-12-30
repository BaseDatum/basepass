// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.vault

/**
 * Frozen Seam W5-S2 autofill target URI resolver.
 *
 * Enforces an explicit allowlist of trusted Android browser packages allowed to supply a
 * `webDomain` from `AssistStructure`. Any non-browser or untrusted application supplying a
 * `webDomain` has that value ignored (preventing cross-app phishing where a malicious app
 * claims `webDomain = "bank.example.com"`) and resolves strictly to `androidapp://<packageName>`.
 */
object AutofillDomainResolver {

    /** Trusted browser package names allowed to supply a `webDomain` from `AssistStructure`. */
    val TRUSTED_BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "org.chromium.chrome",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "org.mozilla.focus",
        "com.brave.browser",
        "com.brave.browser_beta",
        "com.brave.browser_nightly",
        "com.microsoft.emmx",
        "com.microsoft.emmx.beta",
        "com.microsoft.emmx.canary",
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.sbrowser.beta",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.vivaldi.browser",
        "com.duckduckgo.mobile.android",
        "app.vanadium.browser",
        "org.cromite.cromite",
    )

    private val ALLOWED_WEB_SCHEMES: Set<String> = setOf("https", "http")
    private val VALID_PACKAGE_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")
    private val VALID_HOST_REGEX = Regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

    /**
     * Resolve the canonical lookup URI for `FfiVaultHandle.lookupForUri` from an Android
     * `AssistStructure` target package and optional web origin fields.
     *
     * - Trusted browsers MUST provide a valid `webDomain` and an allowed scheme (`https`, `http`,
     *   or `null`/blank which defaults to `https`). Unsafe schemes (`javascript`, `data`, `file`,
     *   `intent`, etc.) or missing/malformed browser domains fail closed with `null`.
     * - Non-browser native apps NEVER have `webDomain` honored; they always resolve to
     *   `androidapp://<packageName>`.
     */
    fun resolveTargetUri(
        packageName: String,
        webDomain: String?,
        webScheme: String?,
    ): String? {
        val pkg = packageName.trim()
        if (pkg.isEmpty() || !VALID_PACKAGE_REGEX.matches(pkg)) {
            return null
        }

        if (pkg in TRUSTED_BROWSER_PACKAGES) {
            val rawDomain = webDomain?.trim()?.lowercase() ?: return null
            if (rawDomain.isEmpty() ||
                rawDomain.contains("..") ||
                !VALID_HOST_REGEX.matches(rawDomain)
            ) {
                return null
            }

            val scheme = webScheme?.trim()?.lowercase()
            val effectiveScheme = when {
                scheme.isNullOrEmpty() -> "https"
                scheme in ALLOWED_WEB_SCHEMES -> scheme
                else -> return null
            }
            return "$effectiveScheme://$rawDomain"
        }

        return "androidapp://$pkg"
    }
}
