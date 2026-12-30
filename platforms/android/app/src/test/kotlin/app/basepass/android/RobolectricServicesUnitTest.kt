// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package app.basepass.android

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
import app.basepass.android.autofill.BasePassAutofillService
import app.basepass.android.vault.AutofillDomainResolver
import app.basepass.android.vault.BackupExclusionPolicy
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
 * Robolectric JVM unit test suite exercising BasePass Android manifest hardening, window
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

        // 2. BasePassAutofillService must declare android.permission.BIND_AUTOFILL_SERVICE.
        val autofillComponent = ComponentName(context, BasePassAutofillService::class.java)
        val autofillInfo = getServiceInfoCompat(pm, autofillComponent, PackageManager.GET_META_DATA)
        assertEquals(
            "BasePassAutofillService must require BIND_AUTOFILL_SERVICE",
            Manifest.permission.BIND_AUTOFILL_SERVICE,
            autofillInfo.permission,
        )
        assertTrue(
            "BasePassAutofillService must be exported for system AutofillManager binding",
            autofillInfo.exported,
        )
        val autofillMatches = queryServicesCompat(
            pm,
            Intent("android.service.autofill.AutofillService").setPackage(context.packageName),
        )
        assertNotNull(
            "BasePassAutofillService must resolve via AutofillService intent filter",
            autofillMatches.firstOrNull { it.serviceInfo.name.endsWith("BasePassAutofillService") },
        )

        // 3. BasePassCredentialProviderService must declare BIND_CREDENTIAL_PROVIDER_SERVICE.
        val credManComponent = ComponentName(
            context.packageName,
            "app.basepass.android.credman.BasePassCredentialProviderService",
        )
        val credManInfo = getServiceInfoCompat(pm, credManComponent, PackageManager.GET_META_DATA)
        assertEquals(
            "BasePassCredentialProviderService must require BIND_CREDENTIAL_PROVIDER_SERVICE",
            "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE",
            credManInfo.permission,
        )
        assertTrue(
            "BasePassCredentialProviderService must be exported for CredentialManager binding",
            credManInfo.exported,
        )
        val credManMatches = queryServicesCompat(
            pm,
            Intent("android.service.credentials.CredentialProviderService").setPackage(context.packageName),
        )
        assertNotNull(
            "BasePassCredentialProviderService must resolve via CredentialProviderService intent filter",
            credManMatches.firstOrNull { it.serviceInfo.name.endsWith("BasePassCredentialProviderService") },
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
