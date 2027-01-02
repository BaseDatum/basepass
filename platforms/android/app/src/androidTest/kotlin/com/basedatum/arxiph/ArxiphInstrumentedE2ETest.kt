// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.basedatum.arxiph.credman.CredentialProviderActivity
import com.basedatum.arxiph.vault.FfiVaultGateway
import com.basedatum.arxiph.vault.PasskeyAssertionInput
import com.basedatum.arxiph.vault.PasskeyAssertionWithHashInput
import com.basedatum.arxiph.vault.PasskeyCreateInput
import com.basedatum.arxiph.vault.PasskeyCreateWithHashInput
import com.basedatum.arxiph.ffi.AndroidKeystoreInit
import com.basedatum.arxiph.ffi.FfiException
import java.io.File
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.xmlpull.v1.XmlPullParser

/**
 * Android API 26+ / API 34+ instrumented end-to-end test suite for Arxiph (T35 / Seam W5-S7).
 *
 * Verifies:
 *  1. `AndroidKeystoreInit.init(context)` loads `libarxiph_ffi.so` and binds `AndroidKeyStore`
 *  2. `MainActivity` enforces `WindowManager.LayoutParams.FLAG_SECURE`
 *  3. Manifest disables OS cloud/D2D backup (`allowBackup == false`) and ships non-empty
 *     `data_extraction_rules.xml` & `full_backup_content.xml` exclusions
 *  4. `ArxiphAutofillService` and `ArxiphCredentialProviderService` are registered with
 *     mandatory system `BIND_AUTOFILL_SERVICE` and `BIND_CREDENTIAL_PROVIDER_SERVICE` guards
 *  5. Live `19 MiB` mobile Argon2id unlock, wrong-password rejection, PQ `ML-DSA-65` + ES256
 *     passkey registration/assertion, public-only `defaultClientConfig`, and clean `shutdown()`
 */
@RunWith(AndroidJUnit4::class)
class ArxiphInstrumentedE2ETest {

    private lateinit var appContext: Context

    @Before
    fun setUp() {
        val targetContext = InstrumentationRegistry.getInstrumentation().targetContext
        appContext = targetContext.applicationContext ?: targetContext
    }

    @Test
    fun androidKeystoreInitLoadsNativeLibraryAndInitializesKeystore() {
        assertTrue(
            "AndroidKeystoreInit.init(context) must return true",
            AndroidKeystoreInit.init(appContext),
        )
        assertTrue(
            "AndroidKeystoreInit.isNativeLibraryLoaded() must be true after init",
            AndroidKeystoreInit.isNativeLibraryLoaded(),
        )
        assertTrue(
            "AndroidKeystoreInit.isInitialized() must be true after init",
            AndroidKeystoreInit.isInitialized(),
        )
        // Idempotent second call must remain true.
        assertTrue(
            "Repeated AndroidKeystoreInit.init(context) must be idempotent",
            AndroidKeystoreInit.init(appContext),
        )
    }

    @Test
    fun manifestDisablesBackupAndIncludesExtractionExclusionRules() {
        val appInfo = appContext.applicationInfo
        assertEquals(
            "android:allowBackup must be false to protect vault SQLite databases",
            0,
            appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP,
        )

        val dataExtractionResId = appContext.resources.getIdentifier(
            "data_extraction_rules",
            "xml",
            appContext.packageName,
        )
        assertTrue(
            "res/xml/data_extraction_rules.xml must be packaged in APK",
            dataExtractionResId != 0,
        )
        assertTrue(
            "data_extraction_rules.xml must declare <exclude> rules for cloud-backup and device-transfer",
            xmlResourceContainsTags(
                resId = dataExtractionResId,
                requiredTags = setOf("cloud-backup", "device-transfer", "exclude"),
            ),
        )

        val fullBackupResId = appContext.resources.getIdentifier(
            "full_backup_content",
            "xml",
            appContext.packageName,
        )
        assertTrue(
            "res/xml/full_backup_content.xml must be packaged in APK",
            fullBackupResId != 0,
        )
        assertTrue(
            "full_backup_content.xml must declare <exclude> rules",
            xmlResourceContainsTags(
                resId = fullBackupResId,
                requiredTags = setOf("full-backup-content", "exclude"),
            ),
        )
    }

    @Test
    fun manifestRegistersAutofillAndCredentialProviderServicesWithSystemPermissions() {
        val pm = appContext.packageManager

        val autofillIntent = Intent("android.service.autofill.AutofillService").apply {
            `package` = appContext.packageName
        }
        val autofillMatches = queryServicesCompat(pm, autofillIntent)
        val autofillService = autofillMatches.firstOrNull { info ->
            info.serviceInfo.name.endsWith("ArxiphAutofillService")
        }
        assertNotNull(
            "ArxiphAutofillService must be registered in AndroidManifest.xml",
            autofillService,
        )
        assertEquals(
            "ArxiphAutofillService must require BIND_AUTOFILL_SERVICE",
            Manifest.permission.BIND_AUTOFILL_SERVICE,
            autofillService!!.serviceInfo.permission,
        )
        assertTrue(
            "ArxiphAutofillService must be exported for system AutofillManager binding",
            autofillService.serviceInfo.exported,
        )

        val credManIntent = Intent("android.service.credentials.CredentialProviderService").apply {
            `package` = appContext.packageName
        }
        val credManMatches = queryServicesCompat(pm, credManIntent)
        val credManService = credManMatches.firstOrNull { info ->
            info.serviceInfo.name.endsWith("ArxiphCredentialProviderService")
        }
        assertNotNull(
            "ArxiphCredentialProviderService must be registered in AndroidManifest.xml",
            credManService,
        )
        assertEquals(
            "ArxiphCredentialProviderService must require BIND_CREDENTIAL_PROVIDER_SERVICE",
            "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE",
            credManService!!.serviceInfo.permission,
        )
        assertTrue(
            "ArxiphCredentialProviderService must be exported for system CredentialManager binding",
            credManService.serviceInfo.exported,
        )
    }

    @Test
    fun mainActivitySetsFlagSecureOnWindow() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val flags = activity.window.attributes.flags
                assertTrue(
                    "MainActivity MUST set WindowManager.LayoutParams.FLAG_SECURE",
                    (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0,
                )
            }
        }
    }

    @Test
    fun mobileVault19MibUnlockAndPasskeyCeremoniesEndToEnd() = runBlocking {
        assertTrue(
            "AndroidKeystoreInit.init(context) must succeed before opening mobile vault",
            AndroidKeystoreInit.init(appContext),
        )

        // Verify public-only Private Base client configuration (never any secret key).
        val clientCfg = FfiVaultGateway.clientConfig()
        assertEquals("16b298ce987a15b1100107555f7a8ca2", clientCfg.appId)
        assertEquals("pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e", clientCfg.publishableKey)
        assertTrue(clientCfg.publishableKey.startsWith("pb_pub_"))
        assertTrue(FfiVaultGateway.ffiVersion().isNotBlank())

        val workDir = File(appContext.filesDir, "e2e-mobile-${UUID.randomUUID()}")
        assertTrue("create ephemeral vault directory", workDir.mkdirs())
        val dbFile = File(workDir, "personal.db")

        val gateway = FfiVaultGateway.openMobile(
            dbPath = dbFile.absolutePath,
            vaultName = "AndroidE2E",
        )
        try {
            // Fresh vaults without an unlock method must remain locked until a master password is set.
            assertTrue("Fresh vault without an unlock method starts locked", gateway.isLocked())

            // Configure mobile low-memory Argon2id master password (19 MiB, t=4, p=1).
            val masterPassword = "android-19mib-faience-pass-2026!"
            gateway.configureMasterPasswordMobile(masterPassword)
            assertFalse("Vault unlocks after configuring master password", gateway.isLocked())

            // Lock vault and assert fail-closed lookup + wrong-password rejection.
            gateway.lock()
            assertTrue("Vault must report locked after lock()", gateway.isLocked())

            var lockedFailure = false
            try {
                gateway.lookupForUri("https://example.com")
            } catch (_: FfiException.Locked) {
                lockedFailure = true
            }
            assertTrue("Locked vault must throw FfiException.Locked on lookupForUri", lockedFailure)

            var wrongPwFailure = false
            try {
                gateway.unlockWithPassword("wrong-android-password")
            } catch (_: FfiException.InvalidCredentials) {
                wrongPwFailure = true
            }
            assertTrue(
                "Wrong master password must throw FfiException.InvalidCredentials",
                wrongPwFailure,
            )
            assertTrue("Vault must remain locked after failed unlock", gateway.isLocked())

            // Unlock with the valid master password.
            gateway.unlockWithPassword(masterPassword)
            assertFalse("Vault must unlock with valid master password", gateway.isLocked())

            // Register a PQ ML-DSA-65 (-49) passkey and verify assertion ceremony.
            val nowMs = 1_767_052_900_000L
            val pqCreated = gateway.passkeyMakeCredential(
                PasskeyCreateInput(
                    origin = "https://auth.android-e2e.example",
                    rpId = "android-e2e.example",
                    rpName = "Android E2E RP",
                    userId = "android-user-01".toByteArray(),
                    userName = "alice@android-e2e.example",
                    userDisplayName = "Alice Android",
                    challenge = "android-pq-reg-challenge-12345678".toByteArray(),
                    pubKeyCredParams = listOf(-49, -7),
                    userVerificationRequired = true,
                    userVerified = true,
                ),
                nowMs = nowMs,
            )
            assertEquals(-49, pqCreated.algorithm)
            assertTrue(pqCreated.credentialId.isNotEmpty())
            assertTrue(pqCreated.attestationObject.isNotEmpty())

            val pqAssertion = gateway.passkeyGetAssertion(
                PasskeyAssertionInput(
                    origin = "https://auth.android-e2e.example",
                    rpId = "android-e2e.example",
                    challenge = "android-pq-assert-challenge-1".toByteArray(),
                    allowCredentialIds = listOf(pqCreated.credentialId),
                    userVerificationRequired = true,
                    userVerified = true,
                ),
            )
            assertArrayEquals(pqCreated.credentialId, pqAssertion.credentialId)
            assertArrayEquals("android-user-01".toByteArray(), pqAssertion.userHandle)
            assertTrue(pqAssertion.authenticatorData.isNotEmpty())
            assertTrue(pqAssertion.signature.isNotEmpty())

            // Register a classical ES256 (-7) fallback passkey for a legacy RP.
            val legacyCreated = gateway.passkeyMakeCredential(
                PasskeyCreateInput(
                    origin = "https://signin.legacy-android.example",
                    rpId = "legacy-android.example",
                    rpName = "Legacy Android RP",
                    userId = "legacy-user-01".toByteArray(),
                    userName = "bob@legacy-android.example",
                    userDisplayName = "Bob",
                    challenge = "android-es256-challenge-12345678".toByteArray(),
                    pubKeyCredParams = listOf(-7),
                    userVerificationRequired = true,
                    userVerified = true,
                ),
                nowMs = nowMs + 1_000L,
            )
            assertEquals(-7, legacyCreated.algorithm)

            // Lookup finds the persisted passkey item by domain.
            val matches = gateway.lookupForUri("https://portal.android-e2e.example/signin")
            assertEquals(1, matches.size)
            assertTrue(matches.first().hasPasskey)

            // Pre-hashed 32-byte clientDataHash (Android Credential Manager privileged browser path)
            // prefers PQ ML-DSA-65 (-49) even when ES256 (-7) is listed first and omits clientDataJson.
            val preHashedCreate = gateway.passkeyMakeCredentialWithClientDataHash(
                PasskeyCreateWithHashInput(
                    origin = "https://browser.pq-hash.example",
                    rpId = "pq-hash.example",
                    rpName = "PQ Hash RP",
                    userId = "android-hash-user-01".toByteArray(),
                    userName = "alice@pq-hash.example",
                    userDisplayName = "Alice Hash",
                    clientDataHash = ByteArray(32) { 0x4A },
                    pubKeyCredParams = listOf(-7, -49),
                    userVerificationRequired = true,
                    userVerified = true,
                ),
                nowMs = nowMs + 2_000L,
            )
            assertEquals(-49, preHashedCreate.algorithm)
            assertTrue(preHashedCreate.clientDataJson.isEmpty())

            val preHashedAssert = gateway.passkeyGetAssertionWithClientDataHash(
                PasskeyAssertionWithHashInput(
                    origin = "https://browser.pq-hash.example",
                    rpId = "pq-hash.example",
                    clientDataHash = ByteArray(32) { 0x5B },
                    allowCredentialIds = listOf(preHashedCreate.credentialId),
                    userVerificationRequired = true,
                    userVerified = true,
                ),
            )
            assertArrayEquals(preHashedCreate.credentialId, preHashedAssert.credentialId)
            assertTrue(preHashedAssert.clientDataJson.isEmpty())
            assertTrue(preHashedAssert.signature.isNotEmpty())

            // Non-32-byte clientDataHash must be rejected via FfiException.Passkey.
            var badHashRejected = false
            try {
                gateway.passkeyGetAssertionWithClientDataHash(
                    PasskeyAssertionWithHashInput(
                        origin = "https://browser.pq-hash.example",
                        rpId = "pq-hash.example",
                        clientDataHash = ByteArray(31) { 0x5B },
                        allowCredentialIds = listOf(preHashedCreate.credentialId),
                        userVerificationRequired = true,
                    userVerified = true,
                    ),
                )
            } catch (_: FfiException.Passkey) {
                badHashRejected = true
            }
            assertTrue("Expected 31-byte clientDataHash to throw FfiException.Passkey", badHashRejected)
        } finally {
            gateway.shutdown()
            assertTrue("Vault must report locked after shutdown()", gateway.isLocked())
            workDir.deleteRecursively()
        }
    }

    @Test
    fun credentialProviderActivityEnforcesFlagSecureOnApi34Plus() {
        // Android Credential Manager Provider ceremonies are strictly API 34+; skip cleanly on
        // API 26–33 emulators so minSdk runs stay 100% green.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return
        }
        ActivityScenario.launch(CredentialProviderActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val flags = activity.window.attributes.flags
                assertTrue(
                    "CredentialProviderActivity MUST set WindowManager.LayoutParams.FLAG_SECURE",
                    (flags and WindowManager.LayoutParams.FLAG_SECURE) != 0,
                )
            }
        }
    }

    private fun xmlResourceContainsTags(resId: Int, requiredTags: Set<String>): Boolean {
        val seen = mutableSetOf<String>()
        val parser = appContext.resources.getXml(resId)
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
    private fun queryServicesCompat(pm: PackageManager, intent: Intent) =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            pm.queryIntentServices(intent, 0)
        }
}
