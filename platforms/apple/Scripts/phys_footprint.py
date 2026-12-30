#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Sample Mach proc_pid_rusage(RUSAGE_INFO_V4) footprint metrics for a macOS/Simulator PID.

Prints one JSON object to stdout:
  {"pid": ..., "phys_footprint_bytes": ..., "lifetime_max_phys_footprint_bytes": ..., "resident_size_bytes": ...}
"""

import ctypes
import ctypes.util
import json
import os
import sys

RUSAGE_INFO_V4 = 4
_U64 = ctypes.c_uint64


class RusageInfoV4(ctypes.Structure):
    """Mirror of XNU `<sys/resource.h>` `struct rusage_info_v4`."""

    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", _U64),
        ("ri_system_time", _U64),
        ("ri_pkg_idle_wkups", _U64),
        ("ri_interrupt_wkups", _U64),
        ("ri_pageins", _U64),
        ("ri_wired_size", _U64),
        ("ri_resident_size", _U64),
        ("ri_phys_footprint", _U64),
        ("ri_proc_start_abstime", _U64),
        ("ri_proc_exit_abstime", _U64),
        ("ri_child_user_time", _U64),
        ("ri_child_system_time", _U64),
        ("ri_child_pkg_idle_wkups", _U64),
        ("ri_child_interrupt_wkups", _U64),
        ("ri_child_pageins", _U64),
        ("ri_child_elapsed_abstime", _U64),
        ("ri_diskio_bytesread", _U64),
        ("ri_diskio_byteswritten", _U64),
        ("ri_cpu_time_qos_default", _U64),
        ("ri_cpu_time_qos_maintenance", _U64),
        ("ri_cpu_time_qos_background", _U64),
        ("ri_cpu_time_qos_utility", _U64),
        ("ri_cpu_time_qos_legacy", _U64),
        ("ri_cpu_time_qos_user_initiated", _U64),
        ("ri_cpu_time_qos_user_interactive", _U64),
        ("ri_billed_system_time", _U64),
        ("ri_serviced_system_time", _U64),
        ("ri_logical_writes", _U64),
        ("ri_lifetime_max_phys_footprint", _U64),
        ("ri_instructions", _U64),
        ("ri_cycles", _U64),
        ("ri_billed_energy", _U64),
        ("ri_serviced_energy", _U64),
        ("ri_interval_max_phys_footprint", _U64),
        ("ri_runnable_time", _U64),
    ]


def _load_proc_pid_rusage():
    candidates = [
        "/usr/lib/libSystem.B.dylib",
        ctypes.util.find_library("System"),
        "/usr/lib/libproc.dylib",
        ctypes.util.find_library("proc"),
    ]
    last_err = None
    for candidate in candidates:
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate, use_errno=True)
            fn = lib.proc_pid_rusage
            fn.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            fn.restype = ctypes.c_int
            return fn
        except (OSError, AttributeError) as exc:
            last_err = exc
    raise OSError(f"unable to load proc_pid_rusage from libSystem/libproc: {last_err}")


def sample_pid(pid: int) -> dict:
    fn = _load_proc_pid_rusage()
    buf = RusageInfoV4()
    if fn(pid, RUSAGE_INFO_V4, ctypes.byref(buf)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"proc_pid_rusage({pid}) failed: {os.strerror(err)} ({err})")
    return {
        "pid": pid,
        "phys_footprint_bytes": int(buf.ri_phys_footprint),
        "lifetime_max_phys_footprint_bytes": int(buf.ri_lifetime_max_phys_footprint),
        "resident_size_bytes": int(buf.ri_resident_size),
    }


def main(argv: list[str]) -> int:
    if (
        len(argv) != 1
        or not argv[0].isascii()
        or not argv[0].isdigit()
        or int(argv[0], 10) <= 0
    ):
        sys.stderr.write("usage: phys_footprint.py <positive-pid>\n")
        return 1

    pid = int(argv[0], 10)
    try:
        payload = sample_pid(pid)
    except OSError as exc:
        sys.stderr.write(f"phys_footprint: {exc}\n")
        return 1

    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
