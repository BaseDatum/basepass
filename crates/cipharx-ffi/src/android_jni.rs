// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Android JNI initialization hooks exported from `libcipharx_ffi.so`.
//!
//! Ensures `encrypted_sqlite::JNI_OnLoad` survives `cdylib` linking on Android (unless the
//! `no-jni-onload` Cargo feature is enabled) and exposes explicit JNI / C-ABI entry points so
//! Kotlin hosts (`com.basedatum.cipharx.ffi.AndroidKeystoreInit`) can pass the Android `Application`
//! `Context` and `JavaVM` before opening any vault.

use std::ffi::c_void;

use jni::JNIEnv;
use jni::objects::{JClass, JObject};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean};

#[cfg(not(feature = "no-jni-onload"))]
use jni::sys::{JavaVM as RawJavaVM, jint};

/// Re-export `encrypted_sqlite::JNI_OnLoad` so it is retained in `libcipharx_ffi.so`'s
/// dynamic symbol table when Android loads the library via `System.loadLibrary("cipharx_ffi")`.
#[cfg(not(feature = "no-jni-onload"))]
pub use encrypted_sqlite::JNI_OnLoad as _reexported_jni_onload;

#[cfg(not(feature = "no-jni-onload"))]
#[used]
static KEEP_JNI_ONLOAD: unsafe extern "system" fn(*mut RawJavaVM, *mut c_void) -> jint =
    encrypted_sqlite::JNI_OnLoad;

fn init_from_jni(env: &JNIEnv<'_>, context: &JObject<'_>) -> Result<(), String> {
    if context.is_null() {
        return Err("Android Context must not be null".to_owned());
    }
    let vm = env
        .get_java_vm()
        .map_err(|err| format!("failed to obtain JavaVM from JNIEnv: {err}"))?;
    let global_ctx = env
        .new_global_ref(context)
        .map_err(|err| format!("failed to promote Android Context to GlobalRef: {err}"))?;
    encrypted_sqlite::init_android_keystore(vm, global_ctx).map_err(|err| err.to_string())
}

/// JNI entry point for `com.basedatum.cipharx.ffi.AndroidKeystoreInit.nativeInit(context: Context): Boolean`.
///
/// # Safety
/// Must be called only by the Android JVM through the matching Kotlin `external fun nativeInit`
/// declaration with a valid `JNIEnv` and `android.content.Context` reference.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_basedatum_cipharx_ffi_AndroidKeystoreInit_nativeInit(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    context: JObject<'_>,
) -> jboolean {
    match init_from_jni(&env, &context) {
        Ok(()) => JNI_TRUE,
        Err(msg) => {
            let _ = env.throw_new("java/lang/IllegalStateException", msg);
            JNI_FALSE
        }
    }
}

/// C-ABI helper for native Android wrappers that already hold raw `JavaVM*` and
/// `jobject` (`android.content.Context`) pointers.
///
/// Returns `0` on success and `-1` on failure.
///
/// # Safety
/// `vm` must be a valid process-lifetime `JavaVM*` and `context` must be a valid JNI
/// `android.content.Context` object reference.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cipharx_android_init_keystore(
    vm: *mut c_void,
    context: *mut c_void,
) -> i32 {
    // SAFETY: Caller upholds valid process-lifetime `JavaVM*` and JNI `Context` pointers.
    match unsafe { encrypted_sqlite::init_android_keystore_raw(vm, context) } {
        Ok(()) => 0,
        Err(_) => -1,
    }
}
