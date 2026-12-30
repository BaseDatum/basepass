# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# ProGuard / R8 keep rules for CiphArx Android (`com.basedatum.cipharx`).

# Keep JNA runtime classes, native struct fields, and callbacks required by UniFFI 0.31.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
}

# Keep generated UniFFI bindings and native library bridge in `com.basedatum.cipharx.ffi`.
-keep class com.basedatum.cipharx.ffi.** { *; }
-keep interface com.basedatum.cipharx.ffi.** { *; }

# Keep AndroidKeystoreInit JNI symbol entry point invoked by `libcipharx_ffi.so`.
-keep class com.basedatum.cipharx.ffi.AndroidKeystoreInit {
    public static native boolean nativeInit(android.content.Context);
    public static boolean init(android.content.Context);
    public static boolean isInitialized();
}

# Keep Android platform adapter callbacks invoked from Rust via UniFFI vtables.
-keep class com.basedatum.cipharx.adapters.** { *; }

# Keep Credential Manager & Autofill service/activity entry points.
-keep class com.basedatum.cipharx.CipharxApplication { *; }
-keep class com.basedatum.cipharx.MainActivity { *; }
-keep class com.basedatum.cipharx.autofill.** { *; }
-keep class com.basedatum.cipharx.credman.** { *; }

# Suppress optional JNA desktop AWT/reflections warnings under R8.
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
