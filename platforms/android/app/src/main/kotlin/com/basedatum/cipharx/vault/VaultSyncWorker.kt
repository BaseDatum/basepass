// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.vault

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.basedatum.cipharx.ffi.AndroidKeystoreInit
import java.util.concurrent.TimeUnit

/**
 * Periodic Android [WorkManager] worker executing Private Base's bounded, resumable sync pass
 * (`syncForAtMostMs(25_000)`) under App Standby Buckets (`G08`, Seam §4.7).
 *
 * Respects locked vaults cleanly (when sealed under `ReceiveAndPark`, Private Base returns
 * `E7200` without failing WorkManager scheduling, and parked batches drain on next unlock).
 */
class VaultSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        if (!AndroidKeystoreInit.isNativeLibraryLoaded()) {
            return Result.success()
        }
        return try {
            val gateway = VaultSessionManager.getOrOpenSynced(applicationContext)
            if (gateway.isLocked()) {
                // Vault is sealed; ReceiveAndPark handles locked sync without decrypting secrets.
                return Result.success()
            }
            val report = gateway.syncForAtMostMs(DEFAULT_BACKGROUND_BUDGET_MS)
            if (report.completed || report.budgetExhausted) {
                Result.success()
            } else {
                Result.retry()
            }
        } catch (_: Throwable) {
            Result.retry()
        }
    }

    companion object {
        const val UNIQUE_WORK_NAME = "cipharx_periodic_bounded_sync"
        private const val DEFAULT_BACKGROUND_BUDGET_MS = 25_000L

        /** Schedule periodic 15-minute connected background sync via [WorkManager]. */
        fun schedulePeriodic(context: Context) {
            val appContext = context.applicationContext ?: context
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = PeriodicWorkRequestBuilder<VaultSyncWorker>(
                15L,
                TimeUnit.MINUTES,
            )
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(appContext).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request,
            )
        }
    }
}
