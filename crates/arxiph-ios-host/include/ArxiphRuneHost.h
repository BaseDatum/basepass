/* SPDX-FileCopyrightText: 2026 BaseDatum */
/* SPDX-License-Identifier: Apache-2.0 OR MIT */

#ifndef ARXIPH_RUNE_HOST_H
#define ARXIPH_RUNE_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Built-in Rune iOS lifecycle symbols exported by crate `rune` ---- */

typedef void *(*rune_ios_view_factory_fn)(void);

typedef struct RuneIosSystemChrome {
    uint32_t orientation_mask;
    bool has_orientations;
    bool status_bar_hidden;
    int32_t status_bar_style;
    bool home_indicator_auto_hidden;
    uint32_t deferred_system_gesture_edges;
} RuneIosSystemChrome;

void rune_ios_view_wake(void *view);
void rune_ios_view_pause(void *view);
void rune_ios_view_resume(void *view);
void rune_ios_view_set_keyboard_inset(void *view, float points);
void rune_ios_view_memory_warning(void *view);
void rune_ios_view_scroll_to_top(void *view);
RuneIosSystemChrome rune_ios_view_system_chrome(void *view);
void rune_ios_view_destroy(void *view);
bool rune_ios_open_url(const char *url_utf8);

/* ---- Arxiph iOS native platform bridge callbacks ---- */

typedef bool (*arxiph_ios_bool_fn)(void);

/* Present the native full-screen camera QR scanner. */
typedef void (*arxiph_ios_void_fn)(void);

/* Scanner overlay update. phase: 0 scanning, 1 verified (text = 4 SAS words), 2 joining,
 * 3 failed (text = message). link: 0 connecting, 1 connected, 2 unreachable (text = message). */
typedef void (*arxiph_ios_scan_status_fn)(
    uint32_t recovered,
    uint32_t total,
    uint32_t phase,
    uint32_t link,
    const char *text_utf8
);

typedef bool (*arxiph_ios_biometric_seal_fn)(
    const char *slot_utf8,
    const char *prompt_utf8,
    const uint8_t *secret_ptr,
    size_t secret_len,
    uint8_t **out_ptr,
    size_t *out_len,
    char **out_err_utf8
);

typedef bool (*arxiph_ios_biometric_unseal_fn)(
    const char *slot_utf8,
    const char *prompt_utf8,
    const uint8_t *sealed_ptr,
    size_t sealed_len,
    uint8_t **out_ptr,
    size_t *out_len,
    char **out_err_utf8
);

typedef bool (*arxiph_ios_biometric_delete_fn)(
    const char *slot_utf8,
    char **out_err_utf8
);

typedef bool (*arxiph_ios_passkey_json_fn)(
    const char *request_json_utf8,
    char **out_response_json_utf8,
    char **out_err_utf8
);

typedef void (*arxiph_ios_notify_str_fn)(const char *value_utf8);
typedef void (*arxiph_ios_free_bytes_fn)(uint8_t *ptr, size_t len);
typedef void (*arxiph_ios_free_cstr_fn)(char *ptr);

typedef struct ArxiphIosNativeCallbacks {
    const char *vault_db_path_utf8;
    const char *app_data_dir_utf8;
    const char *keychain_access_group_utf8;
    const char *biometric_label_utf8;
    arxiph_ios_bool_fn biometric_is_available;
    arxiph_ios_biometric_seal_fn biometric_seal;
    arxiph_ios_biometric_unseal_fn biometric_unseal;
    arxiph_ios_biometric_delete_fn biometric_delete;
    arxiph_ios_bool_fn passkey_supports_prf;
    arxiph_ios_passkey_json_fn passkey_create_json;
    arxiph_ios_passkey_json_fn passkey_get_json;
    arxiph_ios_notify_str_fn on_backup_exclude;
    arxiph_ios_notify_str_fn on_autofill_sync;
    arxiph_ios_free_bytes_fn free_bytes;
    arxiph_ios_free_cstr_fn free_cstr;
    arxiph_ios_void_fn open_invite_scanner;
    arxiph_ios_scan_status_fn on_invite_scan_status;
} ArxiphIosNativeCallbacks;

/* Configure iOS App Group paths, Keychain access group, biometrics, passkeys, and AutoFill hooks.
 * Must be called on the main thread before `arxiph_ios_rune_create_view`. */
void arxiph_ios_rune_configure(const ArxiphIosNativeCallbacks *callbacks);

/* Create a +1 retained `RuneView *` (`UIView *`) hosting the full Rune `arxiph-app` UI.
 * Must be called on the UIKit main thread. Transfer ownership to ARC via
 * `Unmanaged<UIView>.fromOpaque(ptr).takeRetainedValue()`. */
void *arxiph_ios_rune_create_view(void);

/* Immediately lock the active Rune vault session (e.g. when entering iOS background). */
bool arxiph_ios_rune_lock(void);

/* Register an APNs device token hex string with the active Rune Private Base worker. */
bool arxiph_ios_rune_register_apns(
    const char *token_hex_utf8,
    const char *bundle_id_utf8,
    bool sandbox
);

/* Deliver a silent APNs push wake JSON payload to the active Rune Private Base worker. Blocks
 * until handled (max 25 s; a suspended vault is reopened locked and closed again). Call off the
 * main thread. */
bool arxiph_ios_rune_handle_push_wake(const char *payload_json_utf8);

/* Run a bounded background catch-up sync (`sync_for_at_most`) on the active Rune worker and block
 * until it finishes (a suspended vault is reopened locked and closed again). Call off the main
 * thread. */
bool arxiph_ios_rune_run_bounded_sync(uint64_t max_ms);

/* Lock the vault, stop all sync, and close its SQLite database before iOS suspends the app
 * (prevents 0xdead10cc). Blocks until acknowledged (max 5 s): call off the main thread inside a
 * UIApplication background task. Returns true once the database is closed. */
bool arxiph_ios_rune_suspend(void);

/* Reopen the vault closed by arxiph_ios_rune_suspend (sealed, so the lock screen shows). Blocks
 * until acknowledged. */
bool arxiph_ios_rune_resume(void);

/* Scan entry point: one QR payload decoded by the native camera (raw data-segment bytes or the
 * UTF-8 of its string value). */
bool arxiph_ios_rune_submit_scanned_qr(const uint8_t *bytes, size_t len);

/* Scan entry point for binary symbols: error-corrected data codewords + symbol version
 * (`CIQRCodeDescriptor.errorCorrectedPayload` / `.symbolVersion`). */
bool arxiph_ios_rune_submit_scanned_qr_codewords(
    const uint8_t *codewords,
    size_t len,
    uint8_t symbol_version
);

/* Cancel the active invite scan (scanner closed by the user). */
bool arxiph_ios_rune_cancel_invite_scan(void);

/* Return a static NUL-terminated crate version string. */
const char *arxiph_ios_rune_version(void);

#ifdef __cplusplus
}
#endif

#endif /* ARXIPH_RUNE_HOST_H */
