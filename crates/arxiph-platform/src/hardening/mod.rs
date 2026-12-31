// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Process memory-dump and debugger-attachment hardening (Seam W2-S2).
//!
//! Applies platform-specific OS mitigations so unlocked vault secrets are never written into
//! OS crash dumps or inspected by non-privileged debuggers:
//! - Desktop Unix: `setrlimit(RLIMIT_CORE, 0)`
//! - Linux: `prctl(PR_SET_DUMPABLE, 0, ...)`
//! - macOS release builds: `ptrace(PT_DENY_ATTACH, 0, null_mut(), 0)` (skipped in debug builds
//!   so local debuggers and test harnesses continue working)
//! - Windows: `SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)`
//! - Mobile (`ios`, `android`) and other targets: returns cleanly with informative notes.

/// Summary of OS-level process hardening controls applied by [`harden_current_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessHardeningReport {
    /// `true` when OS core dumps were disabled for this process (Unix `RLIMIT_CORE = 0`).
    pub core_dumps_disabled: bool,
    /// `true` when non-privileged debugger attachment was denied (`PR_SET_DUMPABLE = 0` on Linux,
    /// `PT_DENY_ATTACH` on macOS release builds).
    pub ptrace_denied: bool,
    /// `true` when OS crash/error dialogs were suppressed (`SetErrorMode` on Windows).
    pub error_dialogs_suppressed: bool,
    /// Non-sensitive diagnostic notes explaining skipped or failed hardening steps.
    pub notes: Vec<&'static str>,
}

/// Apply OS-appropriate process memory-dump and debugger-attachment hardening to the current
/// process.
///
/// Always returns a [`ProcessHardeningReport`] without panicking on any target (including mobile
/// sandboxes and restricted containers).
#[must_use]
pub fn harden_current_process() -> ProcessHardeningReport {
    let mut report = ProcessHardeningReport {
        core_dumps_disabled: false,
        ptrace_denied: false,
        error_dialogs_suppressed: false,
        notes: Vec::new(),
    };

    #[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
    {
        apply_unix_rlimit_core(&mut report);

        #[cfg(target_os = "linux")]
        apply_linux_non_dumpable(&mut report);

        #[cfg(target_os = "macos")]
        apply_macos_deny_attach(&mut report);
    }

    #[cfg(windows)]
    {
        apply_windows_error_mode(&mut report);
    }

    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        report
            .notes
            .push("process hardening managed by mobile OS sandbox");
    }

    #[cfg(not(any(unix, windows)))]
    {
        report
            .notes
            .push("process hardening not applicable on this target");
    }

    report
}

#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
#[allow(unsafe_code)]
fn apply_unix_rlimit_core(report: &mut ProcessHardeningReport) {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid stack-allocated `libc::rlimit` passed by const pointer to
    // POSIX `setrlimit(RLIMIT_CORE, &limit)` for the duration of the syscall.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc == 0 {
        report.core_dumps_disabled = true;
    } else {
        report.notes.push("setrlimit(RLIMIT_CORE, 0) failed");
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn apply_linux_non_dumpable(report: &mut ProcessHardeningReport) {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` passes only integer arguments to the Linux
    // kernel to clear the process dumpable attribute; no pointers are dereferenced.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        report.ptrace_denied = true;
    } else {
        report.notes.push("prctl(PR_SET_DUMPABLE, 0) failed");
    }
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[allow(unsafe_code)]
fn apply_macos_deny_attach(report: &mut ProcessHardeningReport) {
    // SAFETY: `ptrace(PT_DENY_ATTACH, 0, null_mut(), 0)` is the documented Darwin kernel
    // request marking the current process non-debuggable; a null `addr` pointer is expected.
    let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc == 0 {
        report.ptrace_denied = true;
    } else {
        report.notes.push("ptrace(PT_DENY_ATTACH) failed");
    }
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn apply_macos_deny_attach(report: &mut ProcessHardeningReport) {
    report
        .notes
        .push("PT_DENY_ATTACH skipped in debug builds to preserve debugger and test tooling");
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_windows_error_mode(report: &mut ProcessHardeningReport) {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
    };

    let mode = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
    // SAFETY: `SetErrorMode` accepts a Win32 bitmask of `SEM_*` constants with no pointer
    // arguments or memory-safety preconditions.
    let _previous = unsafe { SetErrorMode(mode) };
    report.error_dialogs_suppressed = true;
    report
        .notes
        .push("SetErrorMode suppressed Windows critical error and crash UI dialogs");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
    #[allow(unsafe_code)]
    fn query_core_rlimit() -> (libc::c_int, libc::rlimit) {
        let mut current = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `current` is a valid mutable stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut current) };
        (rc, current)
    }

    #[test]
    fn harden_current_process_applies_platform_controls_cleanly() {
        let report = harden_current_process();

        #[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
        {
            assert!(report.core_dumps_disabled);
            let (rc, current) = query_core_rlimit();
            assert_eq!(rc, 0);
            assert_eq!(current.rlim_cur, 0);
            assert_eq!(current.rlim_max, 0);
        }

        #[cfg(target_os = "linux")]
        assert!(report.ptrace_denied);

        #[cfg(all(target_os = "macos", debug_assertions))]
        {
            assert!(!report.ptrace_denied);
            assert!(!report.notes.is_empty());
        }

        #[cfg(windows)]
        assert!(report.error_dialogs_suppressed);
    }
}
