// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.cipharx

import android.content.Context
import android.view.View

/**
 * Host surface bridge prepared for embedding `dev.rune.RuneView` inside [MainActivity] once
 * Rune Android surface libraries are linked.
 *
 * Wave 5 keeps `platforms/android` 100% Rune-free (linking only Rune-free `cipharx-ffi`),
 * while preserving a clean, zero-churn attachment seam for the main app host shell.
 */
interface RuneHostBridge {
    /** Return `true` if a compiled `dev.rune.RuneView` implementation is linked at runtime. */
    fun isRuneSurfaceAvailable(): Boolean

    /** Create an embeddable Rune host view if available, or `null` to use the native Faience shell. */
    fun createSurfaceViewOrNull(context: Context): View?
}

/**
 * Default Wave 5 [RuneHostBridge] reporting native Android host mode without pulling any
 * `rune` / `rune-kit-core` dependencies into the Android APK or Credential Provider services.
 */
object DefaultRuneHostBridge : RuneHostBridge {
    override fun isRuneSurfaceAvailable(): Boolean = false

    override fun createSurfaceViewOrNull(context: Context): View? = null
}
