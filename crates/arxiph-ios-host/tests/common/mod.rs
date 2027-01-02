// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared helpers for `arxiph-ios-host` C-ABI integration tests (throwaway in-memory keystore,
//! temp vaults, headless phone runtime).

#![allow(dead_code)]

use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use arxiph_app::AppState;
use arxiph_app::worker::WorkerCommand;
use arxiph_ios_host::{ArxiphIosNativeCallbacks, ArxiphIosScanStatusFn, ArxiphIosVoidFn};
use rune::{Env, Runtime};

/// Env var marking the re-executed child process that runs with no desktop defaults.
pub const CHILD_MARKER: &str = "ARXIPH_IOS_HOST_TEST_CHILD";

/// Re-run `test_name` in a child process with an empty environment (no `HOME`,
/// `ARXIPH_DATA_DIR`, `XDG_*`), a read-only working directory, and the throwaway in-memory
/// keystore, so any fallback to a desktop default path fails loudly instead of touching the
/// owner's real data. Returns the child's combined output.
pub fn run_isolated_child(test_name: &str, extra_env: &[(&str, &str)]) -> String {
    let sandbox = tempfile::tempdir().expect("sandbox");
    let readonly_cwd = sandbox.path().join("readonly-cwd");
    std::fs::create_dir_all(&readonly_cwd).expect("cwd");
    let container = sandbox.path().join("AppGroupContainer");
    std::fs::create_dir_all(&container).expect("container");
    set_mode(&readonly_cwd, 0o555);

    let exe = std::env::current_exe().expect("test exe");
    let mut cmd = Command::new(exe);
    cmd.arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env_clear()
        .env(CHILD_MARKER, "1")
        .env("ARXIPH_KEYSTORE", "memory")
        .env("PRIVATEBASE_QUICKSTART_KEYSTORE", "in-memory-test")
        .env("ARXIPH_PRIVATEBASE_RELAY_URL", "off")
        .env("ARXIPH_TEST_CONTAINER", &container)
        .env("TMPDIR", sandbox.path())
        .current_dir(&readonly_cwd);
    #[cfg(windows)]
    {
        // Windows child processes need SystemRoot/WinDir for Winsock/CNG and TEMP/TMP for
        // temp files; user profile and desktop data env vars remain unset.
        for key in ["SYSTEMROOT", "WINDIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd.env("TEMP", sandbox.path()).env("TMP", sandbox.path());
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn isolated child");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    set_mode(&readonly_cwd, 0o755);
    let leaked: Vec<_> = std::fs::read_dir(&readonly_cwd)
        .expect("list cwd")
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .collect();
    assert!(out.status.success(), "isolated child failed:\n{text}");
    assert!(
        leaked.is_empty(),
        "child wrote desktop-default files into the working directory: {leaked:?}"
    );
    text
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

/// App Group container directory handed to the child.
pub fn child_container() -> PathBuf {
    PathBuf::from(std::env::var_os("ARXIPH_TEST_CONTAINER").expect("container env"))
}

/// Configure the iOS host exactly as `ArxiphRuneNativeBridge.configure` does: vault path
/// `<container>/Vaults/Personal.sqlite3`, no Keychain group, no biometrics or passkeys.
pub fn configure_ios_host(
    container: &Path,
    open_scanner: Option<ArxiphIosVoidFn>,
    scan_status: Option<ArxiphIosScanStatusFn>,
) -> PathBuf {
    let vaults = container.join("Vaults");
    std::fs::create_dir_all(&vaults).expect("vaults dir");
    let db = vaults.join("Personal.sqlite3");
    let db_c = CString::new(db.to_string_lossy().as_bytes()).expect("cstr");
    let dir_c = CString::new(container.to_string_lossy().as_bytes()).expect("cstr");
    let label_c = CString::new("Face ID").expect("cstr");
    let cb = ArxiphIosNativeCallbacks {
        vault_db_path_utf8: db_c.as_ptr(),
        app_data_dir_utf8: dir_c.as_ptr(),
        keychain_access_group_utf8: std::ptr::null(),
        biometric_label_utf8: label_c.as_ptr(),
        biometric_is_available: None,
        biometric_seal: None,
        biometric_unseal: None,
        biometric_delete: None,
        passkey_supports_prf: None,
        passkey_create_json: None,
        passkey_get_json: None,
        on_backup_exclude: None,
        on_autofill_sync: None,
        free_bytes: None,
        free_cstr: None,
        open_invite_scanner: open_scanner,
        on_invite_scan_status: scan_status,
    };
    // SAFETY: `cb` and every string it points to outlive the call.
    unsafe { arxiph_ios_host::arxiph_ios_rune_configure(&cb) };
    db
}

/// Advance frames until animations settle.
pub fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..8 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

/// Pump worker events into the UI until `pred` holds or `timeout` passes.
pub fn poll_until(
    rt: &mut Runtime<AppState>,
    timeout: Duration,
    mut pred: impl FnMut(&AppState) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut changed = false;
        rt.update(|s, tx| {
            let now = s.clock + 0.016;
            changed = s.poll(now, tx);
        });
        if changed || rt.animating() {
            settle(rt);
        }
        if pred(&rt.state) {
            settle(rt);
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

/// Phone-sized headless runtime.
pub fn phone_runtime(state: AppState) -> Runtime<AppState> {
    let mut rt = arxiph_app::build_mobile_app(state).headless_runtime(
        arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE,
        Env::new(true, 1.0),
    );
    rt.set_safe_area([59.0, 0.0, 34.0, 0.0]);
    settle(&mut rt);
    rt
}

/// Stop the runtime's vault worker cleanly.
pub fn shutdown(rt: &mut Runtime<AppState>) {
    if let Some(w) = rt.state.worker.clone() {
        let _ = w.send(WorkerCommand::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(15);
        while !w.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

/// QR byte-mode data codewords (Version 10–26 header layout) carrying `payload`, as iOS
/// `CIQRCodeDescriptor.errorCorrectedPayload` delivers them.
pub fn byte_mode_codewords(payload: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(24 + payload.len() * 8);
    let mut put = |v: u32, n: usize| {
        for i in (0..n).rev() {
            bits.push((v >> i) & 1 == 1);
        }
    };
    put(0b0100, 4);
    put(u32::try_from(payload.len()).expect("len"), 16);
    for b in payload {
        put(u32::from(*b), 8);
    }
    put(0, 4);
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, bit) in bits.iter().enumerate() {
        if *bit {
            out[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    out.extend([0xEC, 0x11]);
    out
}

pub fn submit_frame(frame: &[u8], as_codewords: bool) {
    if as_codewords {
        let cw = byte_mode_codewords(frame);
        // SAFETY: pointer/length describe a live buffer.
        unsafe {
            arxiph_ios_host::arxiph_ios_rune_submit_scanned_qr_codewords(cw.as_ptr(), cw.len(), 20)
        };
    } else {
        // SAFETY: pointer/length describe a live buffer.
        unsafe { arxiph_ios_host::arxiph_ios_rune_submit_scanned_qr(frame.as_ptr(), frame.len()) };
    }
}
