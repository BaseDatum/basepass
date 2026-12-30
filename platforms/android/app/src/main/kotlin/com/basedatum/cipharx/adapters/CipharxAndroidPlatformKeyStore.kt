// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.adapters

import android.content.Context
import com.basedatum.cipharx.ffi.FfiException
import com.basedatum.cipharx.ffi.FfiPlatformKeyAvailability
import com.basedatum.cipharx.ffi.FfiPlatformKeyKind
import com.basedatum.cipharx.ffi.FfiPlatformKeyStore
import com.google.android.gms.auth.blockstore.Blockstore
import com.google.android.gms.auth.blockstore.BlockstoreClient
import com.google.android.gms.auth.blockstore.DeleteBytesRequest
import com.google.android.gms.auth.blockstore.RetrieveBytesRequest
import com.google.android.gms.auth.blockstore.StoreBytesData
import com.google.android.gms.tasks.Task
import com.google.android.gms.tasks.Tasks
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Android [FfiPlatformKeyStore] backed by Google Play Services Block Store (`16.4.0`) for
 * restore-only end-to-end encrypted platform recovery keys (`G06`).
 *
 * Enforces `isEndToEndEncryptionAvailable` before writing any item, enumerates persisted labels
 * via `RetrieveBytesRequest.Builder().setRetrieveAll(true)` so labels survive process restarts,
 * and degrades cleanly on de-Googled devices where Play Services / Block Store is absent.
 */
class CipharxAndroidPlatformKeyStore(
    context: Context,
) : FfiPlatformKeyStore {

    private val appContext: Context = context.applicationContext ?: context
    private val executor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "cipharx-blockstore").apply { isDaemon = true }
    }

    private companion object {
        const val BLOCKSTORE_TIMEOUT_SECS: Long = 5L
    }

    private fun obtainClientOrNull(): BlockstoreClient? = try {
        Blockstore.getClient(appContext)
    } catch (_: Throwable) {
        // De-Googled / non-GMS device fallback.
        null
    }

    override fun kind(): FfiPlatformKeyKind = FfiPlatformKeyKind.ANDROID_BLOCK_STORE

    override fun availability(): FfiPlatformKeyAvailability {
        val client = obtainClientOrNull() ?: return FfiPlatformKeyAvailability.UNAVAILABLE
        return try {
            if (awaitTask(client.isEndToEndEncryptionAvailable)) {
                FfiPlatformKeyAvailability.AVAILABLE
            } else {
                FfiPlatformKeyAvailability.NOT_END_TO_END_ENCRYPTED
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            FfiPlatformKeyAvailability.UNAVAILABLE
        } catch (_: Throwable) {
            FfiPlatformKeyAvailability.UNAVAILABLE
        }
    }

    fun isAvailable(): Boolean = availability() == FfiPlatformKeyAvailability.AVAILABLE

    override fun storeItem(label: String, value: ByteArray) {
        if (label.isBlank()) {
            throw FfiException.Platform("Block Store item label must not be empty")
        }
        val client = obtainClientOrNull()
            ?: throw FfiException.Platform("Google Play Services Block Store is unavailable on this device")
        if (availability() != FfiPlatformKeyAvailability.AVAILABLE) {
            throw FfiException.Platform("Android Block Store end-to-end encryption is unavailable")
        }
        try {
            val request = StoreBytesData.Builder()
                .setKey(label)
                .setBytes(value)
                .setShouldBackupToCloud(true)
                .build()
            awaitTask(client.storeBytes(request))
        } catch (err: FfiException) {
            throw err
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw FfiException.Platform("Android Block Store storeItem interrupted")
        } catch (_: Throwable) {
            throw FfiException.Platform("Android Block Store storeItem failed")
        }
    }

    override fun loadItem(label: String): ByteArray? {
        if (label.isBlank()) {
            return null
        }
        val client = obtainClientOrNull() ?: return null
        return try {
            val request = RetrieveBytesRequest.Builder()
                .setKeys(listOf(label))
                .build()
            val response = awaitTask(client.retrieveBytes(request))
            val bytes = response.blockstoreDataMap[label]?.bytes
            if (bytes == null || bytes.isEmpty()) null else bytes
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw FfiException.Platform("Android Block Store loadItem interrupted")
        } catch (_: Throwable) {
            throw FfiException.Platform("Android Block Store loadItem failed")
        }
    }

    override fun listLabels(): List<String> {
        val client = obtainClientOrNull() ?: return emptyList()
        return try {
            val request = RetrieveBytesRequest.Builder()
                .setRetrieveAll(true)
                .build()
            val response = awaitTask(client.retrieveBytes(request))
            response.blockstoreDataMap.keys
                .filter { it.isNotBlank() }
                .sorted()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw FfiException.Platform("Android Block Store listLabels interrupted")
        } catch (_: Throwable) {
            throw FfiException.Platform("Android Block Store listLabels failed")
        }
    }

    override fun deleteItem(label: String) {
        if (label.isBlank()) return
        val client = obtainClientOrNull() ?: return
        try {
            val request = DeleteBytesRequest.Builder()
                .setKeys(listOf(label))
                .build()
            awaitTask(client.deleteBytes(request))
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw FfiException.Platform("Android Block Store deleteItem interrupted")
        } catch (_: Throwable) {
            throw FfiException.Platform("Android Block Store deleteItem failed")
        }
    }

    override fun osBackupEligible(): Boolean =
        availability() == FfiPlatformKeyAvailability.AVAILABLE

    private fun <T> awaitTask(task: Task<T>): T {
        val future = executor.submit<T> {
            Tasks.await(task, BLOCKSTORE_TIMEOUT_SECS, TimeUnit.SECONDS)
        }
        return future.get(BLOCKSTORE_TIMEOUT_SECS + 1L, TimeUnit.SECONDS)
    }
}
