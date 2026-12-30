// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx

import android.app.Activity
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import com.basedatum.cipharx.adapters.CipharxAndroidPlatformKeyStore
import com.basedatum.cipharx.vault.VaultSessionManager
import com.basedatum.cipharx.vault.VaultSyncWorker
import com.basedatum.cipharx.ffi.AndroidKeystoreInit
import com.basedatum.cipharx.ffi.registerPlatformKeyStore
import java.util.concurrent.atomic.AtomicInteger

/**
 * CiphArx Android [Application] entry point.
 *
 * Performs mandatory early initialization before any vault is opened:
 * 1. Calls [AndroidKeystoreInit.init] to load `libcipharx_ffi.so` and initialize
 *    `encrypted-sqlite`'s `AndroidKeyStore` JNI bridge.
 * 2. Registers [CipharxAndroidPlatformKeyStore] via `registerPlatformKeyStore` for restore-only
 *    recovery keys (degrading gracefully when Google Play Services Block Store is unavailable).
 * 3. Installs process-wide background & screen-off lifecycle hooks that immediately lock the
 *    vault and evict decryption keys from RAM.
 */
class CipharxApplication : Application() {

    private val startedActivities = AtomicInteger(0)

    @Volatile
    var keystoreInitialized: Boolean = false
        private set

    @Volatile
    var startupStatusNote: String = "Initializing Android KeyStore"
        private set

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                VaultSessionManager.lockIfOpen()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        initializeNativeKeystoreAndPlatformStore()
        installAutoLockHooks()
        runCatching { VaultSyncWorker.schedulePeriodic(applicationContext) }
    }

    private fun initializeNativeKeystoreAndPlatformStore() {
        try {
            val ok = AndroidKeystoreInit.init(applicationContext)
            keystoreInitialized = ok
            startupStatusNote = if (ok) {
                "AndroidKeyStore JNI initialized"
            } else {
                "AndroidKeyStore JNI initialization returned false"
            }
            if (AndroidKeystoreInit.isNativeLibraryLoaded()) {
                val platformKeyStore = CipharxAndroidPlatformKeyStore(applicationContext)
                registerPlatformKeyStore(platformKeyStore)
            }
        } catch (_: UnsatisfiedLinkError) {
            keystoreInitialized = false
            startupStatusNote = "libcipharx_ffi.so not packaged in this build"
        } catch (t: Throwable) {
            keystoreInitialized = false
            startupStatusNote = "Keystore startup error: ${t.javaClass.simpleName}"
        }
    }

    private fun installAutoLockHooks() {
        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit

            override fun onActivityStarted(activity: Activity) {
                startedActivities.incrementAndGet()
            }

            override fun onActivityStopped(activity: Activity) {
                val remaining = startedActivities.decrementAndGet().coerceAtLeast(0)
                if (remaining == 0 && !activity.isChangingConfigurations) {
                    VaultSessionManager.lockIfOpen()
                }
            }
        })

        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenOffReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(screenOffReceiver, filter)
        }
    }
}
