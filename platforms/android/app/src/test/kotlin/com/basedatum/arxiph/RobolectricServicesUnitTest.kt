// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.content.pm.ServiceInfo
import android.os.Build
import android.view.WindowManager
import androidx.test.core.app.ApplicationProvider
import com.basedatum.arxiph.autofill.AssistStructureParser
import com.basedatum.arxiph.autofill.AutofillAuthActivity
import com.basedatum.arxiph.autofill.AutofillFieldKind
import com.basedatum.arxiph.autofill.AutofillNodeDescriptor
import com.basedatum.arxiph.autofill.ArxiphAutofillService
import com.basedatum.arxiph.credman.ArxiphCredentialProviderService
import com.basedatum.arxiph.credman.AssetLinksFetcher
import com.basedatum.arxiph.credman.CredentialProviderActivity
import com.basedatum.arxiph.credman.DigitalAssetLinksVerifier
import com.basedatum.arxiph.credman.WebAuthnJsonCodec
import kotlinx.coroutines.runBlocking
import com.basedatum.arxiph.vault.AutofillDomainResolver
import com.basedatum.arxiph.vault.BackupExclusionPolicy
import com.basedatum.arxiph.vault.PasskeyAssertionOutput
import com.basedatum.arxiph.vault.PasskeyCreateOutput
import com.basedatum.arxiph.vault.VaultSessionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.xmlpull.v1.XmlPullParser

/**
 * Robolectric JVM unit test suite exercising Arxiph Android manifest hardening, window
 * privacy flags, system service permissions, and domain/backup policies under Android
 * runtime shadows across both API 26 (minSdk) and API 34 (Credential Manager) (Seam W6-S1).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 34])
class RobolectricServicesUnitTest {

    @Test
    fun mainActivitySetsFlagSecureUnderAndroidRuntimeShadows() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
        try {
            val activity = controller.get()
            val windowFlags = activity.window.attributes.flags
            assertTrue(
                "MainActivity MUST set WindowManager.LayoutParams.FLAG_SECURE (API ${Build.VERSION.SDK_INT})",
                (windowFlags and WindowManager.LayoutParams.FLAG_SECURE) != 0,
            )
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun mergedManifestEnforcesSystemServicePermissionsAndDisablesBackup() {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val pm = context.packageManager

        // 1. OS cloud & D2D backup must be disabled in merged AndroidManifest.xml.
        val appInfo = context.applicationInfo
        assertEquals(
            "applicationInfo.flags must have FLAG_ALLOW_BACKUP == 0 (API ${Build.VERSION.SDK_INT})",
            0,
            appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP,
        )

        // Verify XML backup-exclusion resources are packaged and readable via Robolectric resources.
        assertTrue(
            "res/xml/data_extraction_rules.xml must declare cloud-backup, device-transfer, and exclude tags",
            xmlResourceContainsTags(
                context = context,
                resId = R.xml.data_extraction_rules,
                requiredTags = setOf("cloud-backup", "device-transfer", "exclude"),
            ),
        )
        assertTrue(
            "res/xml/full_backup_content.xml must declare full-backup-content and exclude tags",
            xmlResourceContainsTags(
                context = context,
                resId = R.xml.full_backup_content,
                requiredTags = setOf("full-backup-content", "exclude"),
            ),
        )

        // 2. ArxiphAutofillService must declare android.permission.BIND_AUTOFILL_SERVICE.
        val autofillComponent = ComponentName(context, ArxiphAutofillService::class.java)
        val autofillInfo = getServiceInfoCompat(pm, autofillComponent, PackageManager.GET_META_DATA)
        assertEquals(
            "ArxiphAutofillService must require BIND_AUTOFILL_SERVICE",
            Manifest.permission.BIND_AUTOFILL_SERVICE,
            autofillInfo.permission,
        )
        assertTrue(
            "ArxiphAutofillService must be exported for system AutofillManager binding",
            autofillInfo.exported,
        )
        val autofillMatches = queryServicesCompat(
            pm,
            Intent("android.service.autofill.AutofillService").setPackage(context.packageName),
        )
        assertNotNull(
            "ArxiphAutofillService must resolve via AutofillService intent filter",
            autofillMatches.firstOrNull { it.serviceInfo.name.endsWith("ArxiphAutofillService") },
        )

        // 3. ArxiphCredentialProviderService must declare BIND_CREDENTIAL_PROVIDER_SERVICE.
        val credManComponent = ComponentName(
            context.packageName,
            "com.basedatum.arxiph.credman.ArxiphCredentialProviderService",
        )
        val credManInfo = getServiceInfoCompat(pm, credManComponent, PackageManager.GET_META_DATA)
        assertEquals(
            "ArxiphCredentialProviderService must require BIND_CREDENTIAL_PROVIDER_SERVICE",
            "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE",
            credManInfo.permission,
        )
        assertTrue(
            "ArxiphCredentialProviderService must be exported for CredentialManager binding",
            credManInfo.exported,
        )
        val credManMatches = queryServicesCompat(
            pm,
            Intent("android.service.credentials.CredentialProviderService").setPackage(context.packageName),
        )
        assertNotNull(
            "ArxiphCredentialProviderService must resolve via CredentialProviderService intent filter",
            credManMatches.firstOrNull { it.serviceInfo.name.endsWith("ArxiphCredentialProviderService") },
        )
    }

    @Test
    fun autofillDomainResolverAndBackupExclusionPolicyBehaveIdenticallyAcrossApi26AndApi34() {
        // Trusted browsers resolve webDomain to normalized HTTPS/HTTP URI on both API 26 and 34.
        assertEquals(
            "https://login.example.com",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = "Login.Example.COM",
                webScheme = null,
            ),
        )
        assertEquals(
            "https://accounts.firefox.example",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "org.mozilla.firefox",
                webDomain = "accounts.firefox.example",
                webScheme = "https",
            ),
        )

        // Unsafe schemes fail closed with null.
        assertNull(
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.android.chrome",
                webDomain = "example.com",
                webScheme = "javascript",
            ),
        )

        // Untrusted native apps can never spoof a webDomain.
        assertEquals(
            "androidapp://com.untrusted.phisher",
            AutofillDomainResolver.resolveTargetUri(
                packageName = "com.untrusted.phisher",
                webDomain = "secure.bank.example",
                webScheme = "https",
            ),
        )

        // Backup exclusion policy flags every vault database, WAL/SHM sidecar, and lock artifact.
        for (sensitivePath in listOf(
            "personal.db",
            "personal.db-wal",
            "personal.db-shm",
            "personal.db-journal",
            "personal.db.privatebase-lock",
            "vaults/shared.db",
            "privatebase/sealed.bin",
            "attachments/doc.blobs",
        )) {
            assertTrue(
                "Expected '$sensitivePath' to be excluded from Android backup (API ${Build.VERSION.SDK_INT})",
                BackupExclusionPolicy.isSensitiveVaultFile(sensitivePath),
            )
        }

        for (benignPath in listOf("theme.json", "ic_launcher.png", "readme.txt")) {
            assertFalse(
                "Expected '$benignPath' not to be classified as a sensitive vault file",
                BackupExclusionPolicy.isSensitiveVaultFile(benignPath),
            )
        }
    }

    @Test
    fun autofillAuthActivityAndCredentialProviderActivityEnforceFlagSecure() {
        val context = ApplicationProvider.getApplicationContext<Application>()

        // 1. AutofillAuthActivity sets FLAG_SECURE on both API 26 and API 34.
        val autofillIntent = AutofillAuthActivity.createUnlockIntent(
            context = context,
            targetUri = "https://login.example.com",
            usernameIds = arrayListOf(),
            passwordIds = arrayListOf(),
            otpIds = arrayListOf(),
        )
        val autofillController = Robolectric.buildActivity(
            AutofillAuthActivity::class.java,
            autofillIntent,
        ).create()
        try {
            val flags = autofillController.get().window.attributes.flags
            assertTrue(
                "AutofillAuthActivity MUST set FLAG_SECURE (API ${Build.VERSION.SDK_INT})",
                (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0,
            )
        } finally {
            autofillController.destroy()
        }

        // 2. CredentialProviderActivity sets FLAG_SECURE on both API 26 and API 34, and fails
        //    closed cleanly on API < 34 without crashing on API 34-only classes.
        val credController = Robolectric.buildActivity(CredentialProviderActivity::class.java)
            .create()
        try {
            val activity = credController.get()
            val flags = activity.window.attributes.flags
            assertTrue(
                "CredentialProviderActivity MUST set FLAG_SECURE (API ${Build.VERSION.SDK_INT})",
                (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0,
            )
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                assertTrue(
                    "CredentialProviderActivity must finish cleanly on API < 34",
                    activity.isFinishing,
                )
            }
        } finally {
            credController.destroy()
        }
    }

    @Test
    fun assistStructureParserWebAuthnCodecAndLockedSessionBehaveConsistentlyAcrossApis() {
        // Vault session starts strictly locked / unopened (fail-closed for Autofill & CredMan).
        assertNull(VaultSessionManager.currentOrNull())
        assertTrue(VaultSessionManager.isLocked())

        // AssistStructureParser classifies username, password, OTP, and ignores unrelated fields.
        assertEquals(
            AutofillFieldKind.USERNAME,
            AssistStructureParser.classifyField(
                AutofillNodeDescriptor(htmlAutocomplete = "username", htmlType = "email"),
            ),
        )
        assertEquals(
            AutofillFieldKind.PASSWORD,
            AssistStructureParser.classifyField(
                AutofillNodeDescriptor(htmlAutocomplete = "current-password", htmlType = "password"),
            ),
        )
        assertEquals(
            AutofillFieldKind.OTP,
            AssistStructureParser.classifyField(
                AutofillNodeDescriptor(htmlAutocomplete = "one-time-code"),
            ),
        )
        assertNull(
            AssistStructureParser.classifyField(
                AutofillNodeDescriptor(idEntry = "search_query_box", hint = "Search products"),
            ),
        )

        // WebAuthnJsonCodec preserves PQ ML-DSA-65 (-49) and pre-hashed 32-byte clientDataHash.
        val preHash = ByteArray(32) { 0x42 }
        val createJson = """
            {
              "rp": { "id": "pq.example.com", "name": "PQ Example" },
              "user": { "id": "dXNlci0x", "name": "alice@pq.example.com", "displayName": "Alice" },
              "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -49 }
              ],
              "authenticatorSelection": { "userVerification": "required" }
            }
        """.trimIndent()
        val parsedCreate = WebAuthnJsonCodec.parseCreateWithHashRequest(
            requestJson = createJson,
            resolvedOrigin = "https://auth.pq.example.com",
            clientDataHash = preHash,
        )
        assertEquals("pq.example.com", parsedCreate.rpId)
        assertEquals(listOf(-7, -49), parsedCreate.pubKeyCredParams)
        assertEquals(32, parsedCreate.clientDataHash.size)

        val assertJson = """
            {
              "rpId": "pq.example.com",
              "userVerification": "required",
              "allowCredentials": [{ "type": "public-key", "id": "AQIDBA" }]
            }
        """.trimIndent()
        val parsedAssert = WebAuthnJsonCodec.parseAssertionWithHashRequest(
            requestJson = assertJson,
            resolvedOrigin = "https://auth.pq.example.com",
            clientDataHash = preHash,
        )
        assertEquals("pq.example.com", parsedAssert.rpId)
        assertEquals(1, parsedAssert.allowCredentialIds.size)
        assertEquals(32, parsedAssert.clientDataHash.size)

        for (badLen in listOf(0, 31, 33)) {
            var badCreateRejected = false
            try {
                WebAuthnJsonCodec.parseCreateWithHashRequest(
                    requestJson = createJson,
                    resolvedOrigin = "https://auth.pq.example.com",
                    clientDataHash = ByteArray(badLen),
                )
            } catch (_: IllegalArgumentException) {
                badCreateRejected = true
            }
            assertTrue("Expected parseCreateWithHashRequest to reject len=$badLen", badCreateRejected)
        }

        val encodedCreate = WebAuthnJsonCodec.encodeCreateResponse(
            PasskeyCreateOutput(
                credentialId = byteArrayOf(1, 2, 3, 4),
                attestationObject = byteArrayOf(5, 6, 7),
                clientDataJson = ByteArray(0),
                algorithm = -49,
            ),
        )
        assertTrue(encodedCreate.contains("\"publicKeyAlgorithm\":-49"))
        assertTrue(encodedCreate.contains("\"clientDataJSON\""))

        val encodedAssert = WebAuthnJsonCodec.encodeAssertionResponse(
            PasskeyAssertionOutput(
                credentialId = byteArrayOf(1, 2, 3, 4),
                authenticatorData = ByteArray(37) { 0x1D },
                clientDataJson = ByteArray(0),
                signature = byteArrayOf(9, 8, 7),
                userHandle = "u1".toByteArray(),
            ),
        )
        assertTrue(encodedAssert.contains("\"clientDataJSON\""))
        assertTrue(encodedAssert.contains("\"signature\""))

        // Malicious or syntactically invalid RP IDs are rejected.
        for (badRpId in listOf("", " ", "https://example.com", "a..b.com", "127.0.0.1", "com")) {
            assertFalse("Expected invalid rpId '$badRpId'", WebAuthnJsonCodec.isValidRpId(badRpId))
        }
    }

    @Test
    fun digitalAssetLinksVerifierFailsClosedOnUnverifiedCallersAndAcceptsMatchingApp() = runBlocking {
        DigitalAssetLinksVerifier.clearCache()
        val goodDigest = ByteArray(32) { 0x7E }
        val otherDigest = ByteArray(32) { 0x11 }
        val goodFp = (0 until 32).joinToString(":") { "7E" }
        val validDal = """
            [
              {
                "relation": ["delegate_permission/common.get_login_creds"],
                "target": {
                  "namespace": "android_app",
                  "package_name": "com.bank.mobile",
                  "sha256_cert_fingerprints": ["$goodFp"]
                }
              }
            ]
        """.trimIndent()

        // 1. Valid DAL statement matches exact rpId + packageName + signing cert fingerprint.
        val verified = DigitalAssetLinksVerifier.verify(
            rpId = "bank.example",
            packageName = "com.bank.mobile",
            signingCertSha256Digests = listOf(goodDigest),
            fetcher = AssetLinksFetcher { rp -> if (rp == "bank.example") validDal else null },
            useCache = false,
        )
        assertNotNull("Expected matching DAL statement to verify", verified)
        assertEquals("bank.example", verified!!.rpId)
        assertEquals("com.bank.mobile", verified.packageName)

        // 2. Unauthorized package, wrong cert, wrong relation, localhost, missing fetch, and
        //    multi-signer APKs with an unauthorized co-signer must all fail closed (null).
        assertNull(
            DigitalAssetLinksVerifier.verifyStatementJson(
                rpId = "bank.example",
                packageName = "com.evil.spoof",
                signingCertSha256Digests = listOf(goodDigest),
                assetLinksJson = validDal,
            ),
        )
        assertNull(
            DigitalAssetLinksVerifier.verifyStatementJson(
                rpId = "bank.example",
                packageName = "com.bank.mobile",
                signingCertSha256Digests = listOf(otherDigest),
                assetLinksJson = validDal,
            ),
        )
        assertNull(
            DigitalAssetLinksVerifier.verifyStatementJson(
                rpId = "bank.example",
                packageName = "com.bank.mobile",
                signingCertSha256Digests = listOf(goodDigest, otherDigest),
                assetLinksJson = validDal,
            ),
        )
        assertNull(
            DigitalAssetLinksVerifier.verifyStatementJson(
                rpId = "bank.example",
                packageName = "com.bank.mobile",
                signingCertSha256Digests = listOf(goodDigest),
                assetLinksJson = validDal.replace("common.get_login_creds", "common.handle_all_urls"),
            ),
        )
        assertNull(
            DigitalAssetLinksVerifier.verifyStatementJson(
                rpId = "localhost",
                packageName = "com.bank.mobile",
                signingCertSha256Digests = listOf(goodDigest),
                assetLinksJson = validDal,
            ),
        )
        assertNull(
            DigitalAssetLinksVerifier.verify(
                rpId = "bank.example",
                packageName = "com.bank.mobile",
                signingCertSha256Digests = listOf(goodDigest),
                fetcher = AssetLinksFetcher { null },
                useCache = false,
            ),
        )

        // 3. Android native request parser enforces exact rpId binding against verified DAL.
        val nativeAssertJson = """{"rpId":"bank.example","challenge":"AQIDBA"}"""
        val parsedNative = WebAuthnJsonCodec.parseAssertionAndroidNativeRequest(
            requestJson = nativeAssertJson,
            dal = verified,
        )
        assertEquals("bank.example", parsedNative.rpId)
        assertEquals("com.bank.mobile", parsedNative.assetLinkProof.packageName)

        var mismatchedRpRejected = false
        try {
            WebAuthnJsonCodec.parseAssertionAndroidNativeRequest(
                requestJson = """{"rpId":"other.example","challenge":"AQIDBA"}""",
                dal = verified,
            )
        } catch (_: IllegalArgumentException) {
            mismatchedRpRejected = true
        }
        assertTrue("Expected DAL rpId mismatch to throw", mismatchedRpRejected)

        // 4. On API 34+, ArxiphCredentialProviderService.isPasskeyCallerAuthorized allows
        //    matching privileged browser origins and refuses mismatched origins or null callers.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            assertTrue(
                ArxiphCredentialProviderService.isPasskeyCallerAuthorized(
                    rpId = "bank.example",
                    callingAppInfo = null,
                    verifiedBrowserOrigin = "https://login.bank.example",
                ),
            )
            assertFalse(
                ArxiphCredentialProviderService.isPasskeyCallerAuthorized(
                    rpId = "bank.example",
                    callingAppInfo = null,
                    verifiedBrowserOrigin = "https://evil.example",
                ),
            )
            assertFalse(
                ArxiphCredentialProviderService.isPasskeyCallerAuthorized(
                    rpId = "bank.example",
                    callingAppInfo = null,
                    verifiedBrowserOrigin = null,
                    dalFetcher = AssetLinksFetcher { validDal },
                ),
            )
        }
    }

    private fun xmlResourceContainsTags(
        context: Application,
        resId: Int,
        requiredTags: Set<String>,
    ): Boolean {
        val seen = mutableSetOf<String>()
        val parser = context.resources.getXml(resId)
        try {
            var event = parser.eventType
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.START_TAG) {
                    seen.add(parser.name)
                }
                event = parser.next()
            }
        } finally {
            parser.close()
        }
        return requiredTags.all { it in seen }
    }

    @Suppress("DEPRECATION")
    private fun getServiceInfoCompat(
        pm: PackageManager,
        component: ComponentName,
        flags: Int,
    ): ServiceInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getServiceInfo(component, PackageManager.ComponentInfoFlags.of(flags.toLong()))
        } else {
            pm.getServiceInfo(component, flags)
        }

    @Suppress("DEPRECATION")
    private fun queryServicesCompat(
        pm: PackageManager,
        intent: Intent,
    ): List<ResolveInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            pm.queryIntentServices(intent, 0)
        }
}
