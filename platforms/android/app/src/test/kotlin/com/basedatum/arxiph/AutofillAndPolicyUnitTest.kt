// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph

import com.basedatum.arxiph.vault.AutofillDomainResolver
import com.basedatum.arxiph.vault.BackupExclusionPolicy
import com.basedatum.arxiph.vault.ArxiphVaultGateway
import com.basedatum.arxiph.vault.CredentialCandidate
import com.basedatum.arxiph.vault.GeneratedTotp
import com.basedatum.arxiph.vault.PasskeyAssertionAndroidNativeInput
import com.basedatum.arxiph.vault.PasskeyAssertionInput
import com.basedatum.arxiph.vault.PasskeyAssertionOutput
import com.basedatum.arxiph.vault.PasskeyAssertionWithHashInput
import com.basedatum.arxiph.vault.PasskeyCreateAndroidNativeInput
import com.basedatum.arxiph.vault.PasskeyCreateInput
import com.basedatum.arxiph.vault.PasskeyCreateOutput
import com.basedatum.arxiph.vault.PasskeyCreateWithHashInput
import com.basedatum.arxiph.vault.RevealedCredential
import com.basedatum.arxiph.tokens.ArxiphTokens
import java.net.URI
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure JVM unit tests for Android Arxiph autofill domain policy, backup exclusion policy,
 * Faience design tokens, secret redaction, and the frozen [ArxiphVaultGateway] contract
 * (T35 / Seam W5-S7).
 */
class AutofillAndPolicyUnitTest {

    @Test
    fun trustedBrowserAllowlistResolvesWebDomainsAndBlocksUnsafeSchemes() {
        assertTrue(
            "Chrome must be in TRUSTED_BROWSER_PACKAGES",
            "com.android.chrome" in AutofillDomainResolver.TRUSTED_BROWSER_PACKAGES,
        )
        assertTrue(
            "Firefox must be in TRUSTED_BROWSER_PACKAGES",
            "org.mozilla.firefox" in AutofillDomainResolver.TRUSTED_BROWSER_PACKAGES,
        )
        assertFalse(
            "Untrusted packages must never appear in TRUSTED_BROWSER_PACKAGES",
            "com.evil.phisher" in AutofillDomainResolver.TRUSTED_BROWSER_PACKAGES,
        )

        // Trusted browsers resolve webDomain to normalized HTTPS (or explicit HTTP) URI.
        assertEquals(
            "https://login.example.com",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = "Login.Example.COM",
                webScheme = null,
            ),
        )
        assertEquals(
            "https://accounts.bbc.co.uk",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "org.mozilla.firefox",
                webDomain = "accounts.bbc.co.uk",
                webScheme = "https",
            ),
        )
        assertEquals(
            "http://intranet.local",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.brave.browser",
                webDomain = "intranet.local",
                webScheme = "http",
            ),
        )

        // Unsafe schemes or missing/malformed browser domains fail closed with null.
        assertNull(
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = "example.com",
                webScheme = "javascript",
            ),
        )
        assertNull(
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = "example.com",
                webScheme = "file",
            ),
        )
        assertNull(
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = null,
                webScheme = "https",
            ),
        )
        assertNull(
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = "bad..example.com",
                webScheme = "https",
            ),
        )
    }

    @Test
    fun untrustedAppsCannotSpoofWebDomain() {
        // Malicious native app claiming a banking webDomain MUST have webDomain ignored.
        val resolved = AutofillDomainResolver.resolveTargetUri(
            packageName = "com.evil.phisher",
            webDomain = "online.bank.example",
            webScheme = "https",
        )
        assertEquals("androidapp://com.evil.phisher", resolved)
        assertFalse(
            "Spoofed webDomain must never leak into resolved target URI",
            resolved.orEmpty().contains("bank.example"),
        )

        // Regular native app with no webDomain resolves to androidapp://<packageName>.
        assertEquals(
            "androidapp://com.example.wallet",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.example.wallet",
                webDomain = null,
                webScheme = null,
            ),
        )

        // Blank or malformed package names fail closed with null.
        assertNull(AutofillDomainResolver.resolveTargetUri("", "example.com", "https"))
        assertNull(AutofillDomainResolver.resolveTargetUri("   ", null, null))
        assertNull(AutofillDomainResolver.resolveTargetUri("not_a_package", null, null))
    }

    @Test
    fun backupExclusionPolicyFlagsAllSensitiveVaultArtifacts() {
        assertTrue(
            "EXCLUDED_DATABASE_PATTERNS must not be empty",
            BackupExclusionPolicy.EXCLUDED_DATABASE_PATTERNS.isNotEmpty(),
        )
        assertTrue("*.db" in BackupExclusionPolicy.EXCLUDED_DATABASE_PATTERNS)
        assertTrue("*.db-wal" in BackupExclusionPolicy.EXCLUDED_DATABASE_PATTERNS)
        assertTrue("*.db-shm" in BackupExclusionPolicy.EXCLUDED_DATABASE_PATTERNS)
        assertTrue("*.privatebase-lock" in BackupExclusionPolicy.EXCLUDED_DATABASE_PATTERNS)

        val sensitiveFiles = listOf(
            "personal.db",
            "personal.db-wal",
            "personal.db-shm",
            "personal.db-journal",
            "vault.sqlite",
            "vault.sqlite3",
            "personal.db.privatebase-lock",
            "account.privatebase-account",
            ".privatebase-lock",
            "vault.key",
            "vaults/personal.db",
            "vaults/shared-team.db",
            "privatebase/envelope.bin",
            "attachments/item.blobs",
        )
        for (path in sensitiveFiles) {
            assertTrue(
                "Expected '$path' to be classified as a sensitive vault file",
                BackupExclusionPolicy.isSensitiveVaultFile(path),
            )
        }

        val nonSensitiveFiles = listOf(
            "",
            "   ",
            "theme.json",
            "ic_launcher.png",
            "cache/public-icons/example.png",
            "readme.txt",
        )
        for (path in nonSensitiveFiles) {
            assertFalse(
                "Expected '$path' NOT to be classified as a sensitive vault file",
                BackupExclusionPolicy.isSensitiveVaultFile(path),
            )
        }
    }

    @Test
    fun arxiphTokensMatchCanonicalFaiencePalette() {
        // Dark mode: Faience turquoise #44c4c0, Dark Ink #12100e, Obsidian Ink #1a1612, Bone #e8dcc8.
        assertEquals(0xFF44C4C0L, ArxiphTokens.dark.primary)
        assertEquals(0xFF12100EL, ArxiphTokens.dark.bg)
        assertEquals(0xFF1A1612L, ArxiphTokens.dark.surface)
        assertEquals(0xFFE8DCC8L, ArxiphTokens.dark.text)

        // Light mode: Faience turquoise #0b5d63, Bone #e8dcc8, Obsidian Ink #1a1612.
        assertEquals(0xFF0B5D63L, ArxiphTokens.light.primary)
        assertEquals(0xFFE8DCC8L, ArxiphTokens.light.bg)
        assertEquals(0xFFF2EADBL, ArxiphTokens.light.surface)
        assertEquals(0xFF1A1612L, ArxiphTokens.light.text)

        // High-contrast palettes.
        assertEquals(0xFF58D4D0L, ArxiphTokens.darkContrast.primary)
        assertEquals(0xFF064449L, ArxiphTokens.lightContrast.primary)

        // Selector helper parity.
        assertEquals(ArxiphTokens.light, ArxiphTokens.palette(dark = false, highContrast = false))
        assertEquals(ArxiphTokens.dark, ArxiphTokens.palette(dark = true, highContrast = false))
        assertEquals(ArxiphTokens.lightContrast, ArxiphTokens.palette(dark = false, highContrast = true))
        assertEquals(ArxiphTokens.darkContrast, ArxiphTokens.palette(dark = true, highContrast = true))

        // Minimum accessible touch target metric & zero Carnelian accents.
        assertEquals(44f, ArxiphTokens.Metrics.touchTargetMin, 0.001f)
        assertFalse(ArxiphTokens.dark.primary == 0xFFC84B31L)
        assertFalse(ArxiphTokens.light.primary == 0xFFC84B31L)
    }

    @Test
    fun secretBearingDtosRedactPasswordsAndTotpCodesInToString() {
        val secret = RevealedCredential(
            itemId = "01940000-0000-7000-8000-000000000042",
            username = "alice@example.com",
            password = "android-super-secret-2026!",
            totpCode = "94287082",
            totpRemainingSecs = 12,
        )
        val renderedSecret = secret.toString()
        assertTrue(renderedSecret.contains("[REDACTED]"))
        assertFalse(renderedSecret.contains("android-super-secret-2026!"))
        assertFalse(renderedSecret.contains("94287082"))

        val totp = GeneratedTotp(code = "46119246", remainingSecs = 19, periodSecs = 30)
        val renderedTotp = totp.toString()
        assertTrue(renderedTotp.contains("[REDACTED]"))
        assertFalse(renderedTotp.contains("46119246"))
    }

    @Test
    fun vaultGatewayContractEnforcesLockingLookupRevealTotpAndPqPasskeys() = runBlocking {
        val itemId = "01940000-0000-7000-8000-000000000202"
        val candidate = CredentialCandidate(
            itemId = itemId,
            vaultId = "01940000-0000-7000-8000-000000000001",
            title = "Example Cloud",
            username = "alice@example.com",
            primaryDomain = "example.com",
            hasTotp = true,
            hasPasskey = true,
        )
        val secret = RevealedCredential(
            itemId = itemId,
            username = "alice@example.com",
            password = "gateway-secret-password!",
            totpCode = "94287082",
            totpRemainingSecs = 15,
        )
        val totp = GeneratedTotp(code = "94287082", remainingSecs = 15, periodSecs = 30)
        val gateway: ArxiphVaultGateway = FakeVaultGateway(
            initialLocked = true,
            validPassword = "mobile-master-password-2026!",
            candidates = listOf(candidate),
            secrets = mapOf(itemId to secret),
            totps = mapOf(itemId to totp),
        )

        // Locked gateway refuses lookup and reveal.
        assertTrue(gateway.isLocked())
        var threwLocked = false
        try {
            gateway.lookupForUri("https://login.example.com")
        } catch (_: IllegalStateException) {
            threwLocked = true
        }
        assertTrue("Locked gateway must fail closed on lookupForUri", threwLocked)

        // Wrong password fails without unlocking.
        var threwWrongPw = false
        try {
            gateway.unlockWithPassword("wrong-password")
        } catch (_: SecurityException) {
            threwWrongPw = true
        }
        assertTrue("Wrong master password must fail", threwWrongPw)
        assertTrue(gateway.isLocked())

        // Valid password unlocks and enables lookup/reveal/TOTP/passkey ceremonies.
        gateway.unlockWithPassword("mobile-master-password-2026!")
        assertFalse(gateway.isLocked())

        val matches = gateway.lookupForUri("https://portal.example.com/auth")
        assertEquals(1, matches.size)
        assertEquals(itemId, matches.first().itemId)

        val revealed = gateway.revealCredential(itemId, 59L)
        assertEquals("gateway-secret-password!", revealed.password)
        assertEquals("94287082", revealed.totpCode)

        val generated = gateway.generateTotp(itemId, 59L)
        assertEquals("94287082", generated.code)
        assertEquals(30, generated.periodSecs)

        // PQ ML-DSA-65 (-49) preferred when RP offers [-49, -7]; ES256 (-7) fallback for legacy RP.
        val pqCreated = gateway.passkeyMakeCredential(
            PasskeyCreateInput(
                origin = "https://auth.example.com",
                rpId = "example.com",
                rpName = "Example",
                userId = "user-pq".toByteArray(),
                userName = "alice@example.com",
                userDisplayName = "Alice",
                challenge = "pq-challenge".toByteArray(),
                pubKeyCredParams = listOf(-49, -7),
                userVerificationRequired = true,
                userVerified = true,
            ),
            nowMs = 1_767_052_800_000L,
        )
        assertEquals(-49, pqCreated.algorithm)

        val classicalCreated = gateway.passkeyMakeCredential(
            PasskeyCreateInput(
                origin = "https://legacy.example.org",
                rpId = "example.org",
                rpName = "Legacy",
                userId = "user-es256".toByteArray(),
                userName = "bob@example.org",
                userDisplayName = "Bob",
                challenge = "es256-challenge".toByteArray(),
                pubKeyCredParams = listOf(-7),
                userVerificationRequired = true,
                userVerified = true,
            ),
            nowMs = 1_767_052_801_000L,
        )
        assertEquals(-7, classicalCreated.algorithm)

        val assertion = gateway.passkeyGetAssertion(
            PasskeyAssertionInput(
                origin = "https://auth.example.com",
                rpId = "example.com",
                challenge = "assert-challenge".toByteArray(),
                allowCredentialIds = listOf(pqCreated.credentialId),
                userVerificationRequired = true,
                userVerified = true,
            ),
        )
        assertArrayEquals(pqCreated.credentialId, assertion.credentialId)
        assertArrayEquals("user-pq".toByteArray(), assertion.userHandle)

        // Pre-hashed 32-byte clientDataHash flow routes without double-hashing.
        val createHash = ByteArray(32) { 0xA5.toByte() }
        val assertHash = ByteArray(32) { 0x5A.toByte() }
        val preHashedCreated = gateway.passkeyMakeCredentialWithClientDataHash(
            PasskeyCreateWithHashInput(
                origin = "https://auth.example.com",
                rpId = "example.com",
                rpName = "Example",
                userId = "user-prehash".toByteArray(),
                userName = "alice@example.com",
                userDisplayName = "Alice",
                clientDataHash = createHash,
                pubKeyCredParams = listOf(-49, -7),
                userVerificationRequired = true,
                userVerified = true,
            ),
            nowMs = 1_767_052_802_000L,
        )
        assertEquals(-49, preHashedCreated.algorithm)
        assertEquals(0, preHashedCreated.clientDataJson.size)

        val preHashedAssertion = gateway.passkeyGetAssertionWithClientDataHash(
            PasskeyAssertionWithHashInput(
                origin = "https://auth.example.com",
                rpId = "example.com",
                clientDataHash = assertHash,
                allowCredentialIds = listOf(preHashedCreated.credentialId),
                userVerificationRequired = true,
                userVerified = true,
            ),
        )
        assertArrayEquals(preHashedCreated.credentialId, preHashedAssertion.credentialId)
        assertEquals(0, preHashedAssertion.clientDataJson.size)

        // Lock and shutdown both transition gateway to locked.
        gateway.lock()
        assertTrue(gateway.isLocked())
        gateway.shutdown()
        assertTrue(gateway.isLocked())
    }

    private class FakeVaultGateway(
        initialLocked: Boolean,
        private val validPassword: String,
        private val candidates: List<CredentialCandidate>,
        private val secrets: Map<String, RevealedCredential>,
        private val totps: Map<String, GeneratedTotp>,
    ) : ArxiphVaultGateway {
        private var locked: Boolean = initialLocked
        private var closed: Boolean = false
        private val passkeys = linkedMapOf<String, Pair<PasskeyCreateInput, ByteArray>>()

        override fun isLocked(): Boolean = locked || closed

        override fun lock() {
            locked = true
        }

        override fun unlockWithPassword(password: String) {
            if (closed) throw IllegalStateException("vault closed")
            if (password != validPassword) throw SecurityException("invalid credentials")
            locked = false
        }

        override suspend fun lookupForUri(uri: String): List<CredentialCandidate> {
            requireUnlocked()
            val host = runCatching { URI(uri).host?.lowercase() }.getOrNull() ?: return emptyList()
            return candidates.filter { candidate ->
                val domain = candidate.primaryDomain?.lowercase() ?: return@filter false
                host == domain || host.endsWith(".$domain")
            }
        }

        override suspend fun revealCredential(itemId: String, nowUnixSecs: Long): RevealedCredential {
            requireUnlocked()
            return secrets[itemId] ?: throw NoSuchElementException(itemId)
        }

        override suspend fun generateTotp(itemId: String, nowUnixSecs: Long): GeneratedTotp {
            requireUnlocked()
            return totps[itemId] ?: throw NoSuchElementException(itemId)
        }

        override suspend fun passkeyMakeCredential(
            req: PasskeyCreateInput,
            nowMs: Long,
        ): PasskeyCreateOutput {
            requireUnlocked()
            val alg = when {
                req.pubKeyCredParams.isEmpty() || -49 in req.pubKeyCredParams -> -49
                -48 in req.pubKeyCredParams -> -48
                -7 in req.pubKeyCredParams -> -7
                else -> throw IllegalArgumentException("unsupported algorithm")
            }
            val credId = "cred-${req.rpId}-$nowMs".toByteArray()
            passkeys[credId.decodeToString()] = req to credId
            return PasskeyCreateOutput(
                credentialId = credId,
                attestationObject = byteArrayOf(0xA1.toByte(), 0x63, 0x66, 0x6D, 0x74),
                clientDataJson = """{"type":"webauthn.create","origin":"${req.origin}"}""".toByteArray(),
                algorithm = alg,
            )
        }

        override suspend fun passkeyGetAssertion(req: PasskeyAssertionInput): PasskeyAssertionOutput {
            requireUnlocked()
            val match = passkeys.values.firstOrNull { (created, credId) ->
                created.rpId == req.rpId &&
                    (req.allowCredentialIds.isEmpty() ||
                        req.allowCredentialIds.any { it.contentEquals(credId) })
            } ?: throw NoSuchElementException("no passkey for ${req.rpId}")

            return PasskeyAssertionOutput(
                credentialId = match.second,
                authenticatorData = ByteArray(37) { 0x1D },
                clientDataJson = """{"type":"webauthn.get","origin":"${req.origin}"}""".toByteArray(),
                signature = "sig-${req.rpId}".toByteArray(),
                userHandle = match.first.userId,
            )
        }

        override suspend fun passkeyMakeCredentialWithClientDataHash(
            req: PasskeyCreateWithHashInput,
            nowMs: Long,
        ): PasskeyCreateOutput {
            requireUnlocked()
            require(req.clientDataHash.size == 32) { "clientDataHash must be 32 bytes" }
            val alg = when {
                req.pubKeyCredParams.isEmpty() || -49 in req.pubKeyCredParams -> -49
                -48 in req.pubKeyCredParams -> -48
                -7 in req.pubKeyCredParams -> -7
                else -> throw IllegalArgumentException("unsupported algorithm")
            }
            val credId = "cred-hash-${req.rpId}-$nowMs".toByteArray()
            passkeys[credId.decodeToString()] = PasskeyCreateInput(
                origin = req.origin,
                rpId = req.rpId,
                rpName = req.rpName,
                userId = req.userId,
                userName = req.userName,
                userDisplayName = req.userDisplayName,
                challenge = req.clientDataHash,
                pubKeyCredParams = req.pubKeyCredParams,
                userVerificationRequired = req.userVerificationRequired,
                userVerified = req.userVerified,
            ) to credId
            return PasskeyCreateOutput(
                credentialId = credId,
                attestationObject = byteArrayOf(0xA1.toByte(), 0x63, 0x66, 0x6D, 0x74),
                clientDataJson = ByteArray(0),
                algorithm = alg,
            )
        }

        override suspend fun passkeyGetAssertionWithClientDataHash(
            req: PasskeyAssertionWithHashInput,
        ): PasskeyAssertionOutput {
            requireUnlocked()
            require(req.clientDataHash.size == 32) { "clientDataHash must be 32 bytes" }
            val match = passkeys.values.firstOrNull { (created, credId) ->
                created.rpId == req.rpId &&
                    (req.allowCredentialIds.isEmpty() ||
                        req.allowCredentialIds.any { it.contentEquals(credId) })
            } ?: throw NoSuchElementException("no passkey for ${req.rpId}")

            return PasskeyAssertionOutput(
                credentialId = match.second,
                authenticatorData = ByteArray(37) { 0x1D },
                clientDataJson = ByteArray(0),
                signature = "sig-hash-${req.rpId}".toByteArray(),
                userHandle = match.first.userId,
            )
        }

        override suspend fun passkeyMakeCredentialAndroidNative(
            req: PasskeyCreateAndroidNativeInput,
            nowMs: Long,
        ): PasskeyCreateOutput {
            val origin = com.basedatum.arxiph.credman.WebAuthnJsonCodec.resolveNativeAndroidOrigin(
                req.assetLinkProof.signingCertSha256,
            )
            return passkeyMakeCredential(
                PasskeyCreateInput(
                    origin = origin,
                    rpId = req.rpId,
                    rpName = req.rpName,
                    userId = req.userId,
                    userName = req.userName,
                    userDisplayName = req.userDisplayName,
                    challenge = req.challenge,
                    pubKeyCredParams = req.pubKeyCredParams,
                    userVerificationRequired = req.userVerificationRequired,
                ),
                nowMs,
            )
        }

        override suspend fun passkeyGetAssertionAndroidNative(
            req: PasskeyAssertionAndroidNativeInput,
        ): PasskeyAssertionOutput {
            val origin = com.basedatum.arxiph.credman.WebAuthnJsonCodec.resolveNativeAndroidOrigin(
                req.assetLinkProof.signingCertSha256,
            )
            return passkeyGetAssertion(
                PasskeyAssertionInput(
                    origin = origin,
                    rpId = req.rpId,
                    challenge = req.challenge,
                    allowCredentialIds = req.allowCredentialIds,
                    userVerificationRequired = req.userVerificationRequired,
                ),
            )
        }

        override suspend fun shutdown() {
            locked = true
            closed = true
        }

        private fun requireUnlocked() {
            if (isLocked()) {
                throw IllegalStateException("vault is locked")
            }
        }
    }

    @Test
    fun webAuthnOriginValidationAndPreHashedGatewayPreferPqAlgorithmsAndRejectInvalidInputs() = runBlocking {
        // Pure-JVM WebAuthnJsonCodec validation (no org.json / Android framework dependency).
        for (validRpId in listOf("bank.example", "auth.sub.bank.example", "localhost")) {
            assertTrue(
                "Expected valid rpId '$validRpId'",
                com.basedatum.arxiph.credman.WebAuthnJsonCodec.isValidRpId(validRpId),
            )
        }
        for (badRpId in listOf("", " ", "https://bank.example", "a..b.example", "127.0.0.1", "com")) {
            assertFalse(
                "Expected invalid rpId '$badRpId'",
                com.basedatum.arxiph.credman.WebAuthnJsonCodec.isValidRpId(badRpId),
            )
        }

        val certDigest = ByteArray(32) { 0x7E }
        val androidOrigin = com.basedatum.arxiph.credman.WebAuthnJsonCodec.resolveNativeAndroidOrigin(
            certDigest,
        )
        assertTrue(androidOrigin.startsWith("android:apk-key-hash:"))
        assertEquals(
            "https://signin.bank.example",
            com.basedatum.arxiph.credman.WebAuthnJsonCodec.resolveCanonicalOrigin(
                rpId = "bank.example",
                verifiedBrowserOrigin = "https://signin.bank.example",
            ),
        )

        // Non-32-byte Android signing cert digest must fail closed.
        for (badSize in listOf(0, 31, 33)) {
            var nativeOriginFailed = false
            try {
                com.basedatum.arxiph.credman.WebAuthnJsonCodec.resolveNativeAndroidOrigin(
                    ByteArray(badSize),
                )
            } catch (_: IllegalArgumentException) {
                nativeOriginFailed = true
            }
            assertTrue("Expected resolveNativeAndroidOrigin to reject size $badSize", nativeOriginFailed)
        }

        // Cross-origin spoofing, null/blank origin, non-HTTPS, and unverified android:apk-key-hash
        // origins MUST all fail closed in resolveCanonicalOrigin.
        for (rejectedOrigin in listOf(
            null,
            "",
            "   ",
            "https://evil-bank.example",
            "http://bank.example",
            androidOrigin,
        )) {
            var rejected = false
            try {
                com.basedatum.arxiph.credman.WebAuthnJsonCodec.resolveCanonicalOrigin(
                    rpId = "bank.example",
                    verifiedBrowserOrigin = rejectedOrigin,
                )
            } catch (_: IllegalArgumentException) {
                rejected = true
            }
            assertTrue(
                "Expected resolveCanonicalOrigin to fail closed for origin=$rejectedOrigin",
                rejected,
            )
        }

        // Gateway pre-hashed clientDataHash path prefers PQ ML-DSA-65 (-49) even when ES256 (-7)
        // appears first, prefers ML-DSA-44 (-48) over -7, and rejects non-32-byte hashes.
        val gateway = FakeVaultGateway(
            initialLocked = false,
            validPassword = "mobile-master-password-2026!",
            candidates = emptyList(),
            secrets = emptyMap(),
            totps = emptyMap(),
        )
        val validHash = ByteArray(32) { 0x5C }
        val pq65 = gateway.passkeyMakeCredentialWithClientDataHash(
            PasskeyCreateWithHashInput(
                origin = "https://signin.bank.example",
                rpId = "bank.example",
                userId = "alice".toByteArray(),
                userName = "alice@bank.example",
                userDisplayName = "Alice",
                clientDataHash = validHash,
                pubKeyCredParams = listOf(-7, -49),
            ),
            nowMs = 1_798_588_900_000L,
        )
        assertEquals(-49, pq65.algorithm)
        assertTrue(pq65.clientDataJson.isEmpty())

        val pq44 = gateway.passkeyMakeCredentialWithClientDataHash(
            PasskeyCreateWithHashInput(
                origin = "https://signin.pq44.example",
                rpId = "pq44.example",
                userId = "bob".toByteArray(),
                userName = "bob@pq44.example",
                userDisplayName = "Bob",
                clientDataHash = validHash,
                pubKeyCredParams = listOf(-7, -48),
            ),
            nowMs = 1_798_588_901_000L,
        )
        assertEquals(-48, pq44.algorithm)

        val asserted = gateway.passkeyGetAssertionWithClientDataHash(
            PasskeyAssertionWithHashInput(
                origin = "https://signin.bank.example",
                rpId = "bank.example",
                clientDataHash = validHash,
                allowCredentialIds = listOf(pq65.credentialId),
            ),
        )
        assertArrayEquals(pq65.credentialId, asserted.credentialId)
        assertTrue(asserted.clientDataJson.isEmpty())

        var badHashRejected = false
        try {
            gateway.passkeyGetAssertionWithClientDataHash(
                PasskeyAssertionWithHashInput(
                    origin = "https://signin.bank.example",
                    rpId = "bank.example",
                    clientDataHash = ByteArray(31),
                ),
            )
        } catch (_: IllegalArgumentException) {
            badHashRejected = true
        }
        assertTrue("Expected 31-byte clientDataHash to fail", badHashRejected)
    }
}
