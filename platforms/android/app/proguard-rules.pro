# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# ProGuard / R8 keep rules for BasePass Android (`app.basepass.android`).

# Keep JNA runtime classes, native struct fields, and callbacks required by UniFFI 0.31.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
}

# Keep generated UniFFI bindings and native library bridge in `io.basepass.ffi`.
-keep class io.basepass.ffi.** { *; }
-keep interface io.basepass.ffi.** { *; }

# Keep AndroidKeystoreInit JNI symbol entry point invoked by `libbasepass_ffi.so`.
-keep class io.basepass.ffi.AndroidKeystoreInit {
    public static native boolean nativeInit(android.content.Context);
    public static boolean init(android.content.Context);
    public static boolean isInitialized();
}

# Keep Android platform adapter callbacks invoked from Rust via UniFFI vtables.
-keep class app.basepass.adapters.** { *; }

# Keep Credential Manager & Autofill service/activity entry points.
-keep class app.basepass.android.BasePassApplication { *; }
-keep class app.basepass.android.MainActivity { *; }
-keep class app.basepass.android.autofill.** { *; }
-keep class app.basepass.android.credman.** { *; }

# Suppress optional JNA desktop AWT/reflections warnings under R8.
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
