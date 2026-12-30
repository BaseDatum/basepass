// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx.ffi

import android.content.Context

/**
 * Android Keystore JNI initialization bridge for `libcipharx_ffi.so`.
 *
 * Binds directly to `Java_com_basedatum_cipharx_ffi_AndroidKeystoreInit_nativeInit` exported by
 * `crates/cipharx-ffi/src/android_jni.rs`, which promotes the Android `Application` [Context]
 * to a JNI global reference and registers it with `encrypted-sqlite`'s `AndroidKeyStore` backend.
 *
 * Loading `cipharx_ffi` via [System.loadLibrary] before JNA touches it ensures ART invokes
 * `JNI_OnLoad` cleanly.
 */
object AndroidKeystoreInit {
    private const val NATIVE_LIBRARY_NAME = "cipharx_ffi"
    private val initLock = Any()

    @Volatile
    private var libraryLoaded: Boolean = false

    @Volatile
    private var initialized: Boolean = false

    /**
     * Native JNI hook matching `Java_com_basedatum_cipharx_ffi_AndroidKeystoreInit_nativeInit` in
     * `crates/cipharx-ffi/src/android_jni.rs`.
     */
    @JvmStatic
    external fun nativeInit(context: Context): Boolean

    /**
     * Load `libcipharx_ffi.so` and initialize `encrypted-sqlite`'s `AndroidKeyStore` bridge.
     *
     * Always extracts [Context.getApplicationContext] when available so Activity references are
     * never pinned in a JNI global reference. Safe to call repeatedly from any thread.
     */
    fun init(context: Context): Boolean {
        synchronized(initLock) {
            if (initialized) {
                return true
            }
            if (!libraryLoaded) {
                System.loadLibrary(NATIVE_LIBRARY_NAME)
                libraryLoaded = true
            }
            val effectiveContext = context.applicationContext ?: context
            val ok = nativeInit(effectiveContext)
            if (ok) {
                initialized = true
            }
            return ok
        }
    }

    /** Return `true` after [init] has succeeded in this process. */
    fun isInitialized(): Boolean = initialized

    /** Return `true` if `libcipharx_ffi.so` has been loaded into this process. */
    fun isNativeLibraryLoaded(): Boolean = libraryLoaded
}
