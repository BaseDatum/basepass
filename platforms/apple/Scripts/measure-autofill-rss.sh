#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Measure iOS Simulator peak memory footprint (`lifetime_max_phys_footprint_bytes`,
# `phys_footprint_bytes`, and informational `resident_size_bytes`) of Arxiph's AutoFill & Passkey
# Credential Provider hot path (`arxiph-autofill-rss-bench`) against the hard 30.00 MiB
# (31,457,280 bytes) iOS extension Jetsam budget.
#
# Jetsam Accounting Policy (Wave 7 Contract §2.1 #2 & §6 Seam W7-S2):
#   Apple's iOS `memorystatus` / Jetsam daemon enforces `phys_footprint`
#   (`TASK_VM_INFO.phys_footprint` / `ledger.phys_footprint`, sampled here via Mach
#   `proc_pid_rusage(RUSAGE_INFO_V4)` `ri_lifetime_max_phys_footprint` and `ri_phys_footprint`),
#   which counts dirty and compressed anonymous memory while explicitly excluding clean read-only
#   shared dyld-cache and Mach-O TEXT pages counted by `ri_resident_size`.
#   Accordingly, the pass/fail budget gate enforces:
#     - `autofill.lifetime_max_phys_footprint_bytes <= 31_457_280` (30.00 MiB)
#     - `autofill.phys_footprint_bytes <= 31_457_280` (30.00 MiB post-close)
#   `resident_size_bytes` (and `peak_resident_size_bytes`) continue to be measured, written to
#   `target/apple/autofill-rss-report.json`, and printed in the summary table as informational
#   columns (never hidden or omitted).
#
# Usage:
#   platforms/apple/Scripts/measure-autofill-rss.sh \
#       [--profile release-small|release|debug] \
#       [--budget-bytes 31457280] \
#       [--out target/apple/autofill-rss-report.json] \
#       [--items 250] [--skip-build] [--keep-device]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${APPLE_DIR}/../.." && pwd -P)"

# Enforce shared-Mac workspace build discipline.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

PROFILE="release-small"
BUDGET_BYTES=31457280
OUT_PATH="${REPO_ROOT}/target/apple/autofill-rss-report.json"
ITEMS=250
IOS_MIN_VERSION="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
SKIP_BUILD=0
KEEP_DEVICE=0

SIM_UDID=""
SIM_CREATED=0
SIM_RUNTIME=""
RUN_DIR=""
ACTIVE_SPAWN_PID=""
ACTIVE_HOLD_FILE=""

SCENARIO_JSON=""
SCENARIO_MATCHED=0
SCENARIO_PQ_ALG=-49
SCENARIO_CLASSICAL_ALG=-7

log() {
    printf 'measure-autofill-rss: %s\n' "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

cleanup() {
    if [ -n "$ACTIVE_HOLD_FILE" ] && [ -f "$ACTIVE_HOLD_FILE" ]; then
        rm -f "$ACTIVE_HOLD_FILE" 2>/dev/null || true
    fi
    if [ -n "$ACTIVE_SPAWN_PID" ]; then
        kill "$ACTIVE_SPAWN_PID" 2>/dev/null || true
        wait "$ACTIVE_SPAWN_PID" 2>/dev/null || true
    fi
    if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ]; then
        rm -rf "$RUN_DIR" 2>/dev/null || true
    fi
    if [ "$SIM_CREATED" = "1" ] && [ -n "$SIM_UDID" ]; then
        xcrun simctl shutdown "$SIM_UDID" >/dev/null 2>&1 || true
        if [ "$KEEP_DEVICE" = "0" ]; then
            xcrun simctl delete "$SIM_UDID" >/dev/null 2>&1 || true
        else
            log "kept temporary simulator ${SIM_UDID} (--keep-device)"
        fi
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
    cat <<'EOF'
Usage: platforms/apple/Scripts/measure-autofill-rss.sh [OPTIONS]

Builds `arxiph-autofill-rss-bench` (`--features rss-bench`) for `aarch64-apple-ios-sim`,
runs the `seed`, `autofill`, `save`, and `save-queued` scenarios inside an iOS Simulator via
`xcrun simctl spawn`, samples Mach `proc_pid_rusage(RUSAGE_INFO_V4)` via `phys_footprint.py`,
writes a JSON report, prints a summary table, and exits non-zero if `autofill`, `save`, or
`save-queued` exceeds the memory budget.

Options:
  --profile <release-small|release|debug>   Cargo build profile (default: release-small)
  --budget-bytes <int>                      Hard peak RSS ceiling in bytes (default: 31457280 = 30 MiB)
  --out <json-path>                         Output JSON report path (default: target/apple/autofill-rss-report.json)
  --items <N>                               Number of login items to seed (default: 250)
  --skip-build                              Reuse an already-built `arxiph-autofill-rss-bench` binary
  --keep-device                             Keep an ephemeral simulator device on exit
  -h, --help                                Show this help text
EOF
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --profile)
                [ "$#" -ge 2 ] || die "--profile requires an argument"
                PROFILE="$2"
                shift 2
                ;;
            --profile=*)
                PROFILE="${1#--profile=}"
                shift
                ;;
            --budget-bytes)
                [ "$#" -ge 2 ] || die "--budget-bytes requires an integer argument"
                BUDGET_BYTES="$2"
                shift 2
                ;;
            --budget-bytes=*)
                BUDGET_BYTES="${1#--budget-bytes=}"
                shift
                ;;
            --out)
                [ "$#" -ge 2 ] || die "--out requires a path"
                OUT_PATH="$2"
                shift 2
                ;;
            --out=*)
                OUT_PATH="${1#--out=}"
                shift
                ;;
            --items)
                [ "$#" -ge 2 ] || die "--items requires an integer argument"
                ITEMS="$2"
                shift 2
                ;;
            --items=*)
                ITEMS="${1#--items=}"
                shift
                ;;
            --skip-build)
                SKIP_BUILD=1
                shift
                ;;
            --keep-device)
                KEEP_DEVICE=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument: $1 (try --help)"
                ;;
        esac
    done

    case "$PROFILE" in
        release-small|release|debug) ;;
        *) die "invalid --profile '${PROFILE}' (expected release-small, release, or debug)" ;;
    esac

    local int_re='^[0-9]+$'
    if ! [[ "$BUDGET_BYTES" =~ $int_re ]] || [ "$BUDGET_BYTES" -le 0 ]; then
        die "invalid --budget-bytes '${BUDGET_BYTES}' (expected positive integer)"
    fi
    if ! [[ "$ITEMS" =~ $int_re ]] || [ "$ITEMS" -le 0 ]; then
        die "invalid --items '${ITEMS}' (expected positive integer)"
    fi
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found in PATH: $1"
}

has_any_symbol() {
    local binary_path="$1"
    local symbol_regex="$2"
    (nm "$binary_path" 2>/dev/null || true) | awk -v re="$symbol_regex" '
        $0 ~ re { found = 1 }
        END { exit(found ? 0 : 1) }
    '
}

# Resolve an already-booted available iOS iPhone Simulator, or return an available device type
# and runtime so we can create an isolated ephemeral simulator.
resolve_or_select_simulator() {
    python3 - <<'PY'
import json, re, subprocess, sys

def simctl_json(kind):
    proc = subprocess.run(["xcrun", "simctl", "list", "-j", kind], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(f"simctl list {kind} failed: {proc.stderr.strip()}\n")
        sys.exit(1)
    return json.loads(proc.stdout)

def ver_key(v):
    nums = [int(p) for p in re.findall(r"\d+", str(v or ""))]
    return tuple(nums) if nums else (0,)

def is_iphone(name_or_id):
    s = str(name_or_id or "")
    return "iPhone" in s

devices_by_rt = simctl_json("devices").get("devices", {})
booted_candidates = []
available_candidates = []
for rt_id, devs in devices_by_rt.items():
    if "SimRuntime.iOS-" not in rt_id:
        continue
    for d in devs:
        if d.get("isAvailable") is False:
            continue
        if not is_iphone(d.get("name", "")) and not is_iphone(d.get("deviceTypeIdentifier", "")):
            continue
        entry = (ver_key(rt_id), d.get("name", ""), d["udid"], rt_id)
        if d.get("state") == "Booted":
            booted_candidates.append(entry)
        else:
            available_candidates.append(entry)

if booted_candidates:
    _, name, udid, rt_id = max(booted_candidates)
    print(f"REUSE\t{udid}\t{rt_id}\t{name}")
    sys.exit(0)

if available_candidates:
    _, name, udid, rt_id = max(available_candidates)
    print(f"BOOT\t{udid}\t{rt_id}\t{name}")
    sys.exit(0)

runtimes = [
    r for r in simctl_json("runtimes").get("runtimes", [])
    if (r.get("isAvailable") is True or r.get("availability") == "(available)")
    and (r.get("platform") == "iOS" or str(r.get("identifier", "")).startswith("com.apple.CoreSimulator.SimRuntime.iOS-"))
]
if not runtimes:
    sys.stderr.write("no available iOS Simulator runtime found; install via Xcode\n")
    sys.exit(1)

rt = max(runtimes, key=lambda r: (ver_key(r.get("version", "")), str(r.get("identifier", ""))))
dev_types = [
    d for d in (rt.get("supportedDeviceTypes") or [])
    if is_iphone(d.get("name", "")) or is_iphone(d.get("identifier", ""))
]
if not dev_types:
    dev_types = [
        d for d in simctl_json("devicetypes").get("devicetypes", [])
        if is_iphone(d.get("name", "")) or is_iphone(d.get("identifier", ""))
    ]
if not dev_types:
    sys.stderr.write("no available iPhone simulator device type found\n")
    sys.exit(1)

dt = dev_types[-1]
print(f"CREATE\t{dt['identifier']}\t{rt['identifier']}\t{dt.get('name', 'iPhone')}")
PY
}

extract_ready_fields() {
    local stdout_file="$1" scenario="$2" line
    local ready_re="^ARXIPH_RSS_READY pid=([0-9]+) scenario=${scenario} matched=([0-9]+) pq_alg=(-?[0-9]+) classical_alg=(-?[0-9]+)$"
    [ -f "$stdout_file" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        if [[ "$line" =~ $ready_re ]]; then
            printf '%s\t%s\t%s\t%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"
            return 0
        fi
    done <"$stdout_file"
}

run_scenario() {
    local scenario="$1" bin_path="$2" db_path="$3" password="$4"
    local hold_file="${RUN_DIR}/hold-${scenario}"
    local stdout_file="${RUN_DIR}/stdout-${scenario}.log"
    local stderr_file="${RUN_DIR}/stderr-${scenario}.log"

    rm -f "$stdout_file" "$stderr_file"
    # Contract §6.4.1: create hold-file before launch; bench waits until hold-file is removed.
    : >"$hold_file"

    local cmd_args=(--db "$db_path" --scenario "$scenario" --hold-file "$hold_file")
    if [ "$scenario" = "seed" ]; then
        cmd_args+=(--items "$ITEMS")
    fi

    log "running scenario '${scenario}' in simulator ${SIM_UDID}..."
    SIMCTL_CHILD_ARXIPH_RSS_BENCH_PASSWORD="$password" \
        xcrun simctl spawn "$SIM_UDID" "$bin_path" "${cmd_args[@]}" \
        >"$stdout_file" 2>"$stderr_file" &
    local spawn_pid=$!
    ACTIVE_SPAWN_PID="$spawn_pid"
    ACTIVE_HOLD_FILE="$hold_file"

    local ready_fields="" deadline=$((SECONDS + 180))
    while [ "$SECONDS" -lt "$deadline" ]; do
        ready_fields="$(extract_ready_fields "$stdout_file" "$scenario")"
        if [ -n "$ready_fields" ]; then
            break
        fi
        if ! kill -0 "$spawn_pid" 2>/dev/null; then
            ready_fields="$(extract_ready_fields "$stdout_file" "$scenario")"
            break
        fi
        sleep 0.05
    done

    if [ -z "$ready_fields" ]; then
        rm -f "$hold_file" 2>/dev/null || true
        if kill -0 "$spawn_pid" 2>/dev/null; then
            log "error: scenario '${scenario}' timed out waiting for ARXIPH_RSS_READY"
        else
            local fail_rc=0
            wait "$spawn_pid" || fail_rc=$?
            ACTIVE_SPAWN_PID=""
            log "error: scenario '${scenario}' exited (${fail_rc}) before ARXIPH_RSS_READY"
        fi
        if [ -s "$stderr_file" ]; then
            cat "$stderr_file" >&2
        fi
        exit 1
    fi

    local ready_pid matched pq_alg classical_alg
    IFS=$'\t' read -r ready_pid matched pq_alg classical_alg <<<"$ready_fields"

    local fp_json=""
    if ! fp_json="$(python3 "${SCRIPT_DIR}/phys_footprint.py" "$ready_pid")"; then
        rm -f "$hold_file" 2>/dev/null || true
        die "phys_footprint.py failed for scenario '${scenario}' (pid=${ready_pid})"
    fi

    # Release the held process and verify clean exit 0.
    rm -f "$hold_file"
    ACTIVE_HOLD_FILE=""

    local exit_rc=0
    wait "$spawn_pid" || exit_rc=$?
    ACTIVE_SPAWN_PID=""
    if [ "$exit_rc" -ne 0 ]; then
        log "error: scenario '${scenario}' exited with status ${exit_rc}"
        if [ -s "$stderr_file" ]; then
            cat "$stderr_file" >&2
        fi
        exit 1
    fi

    SCENARIO_JSON="$fp_json"
    SCENARIO_MATCHED="$matched"
    SCENARIO_PQ_ALG="$pq_alg"
    SCENARIO_CLASSICAL_ALG="$classical_alg"
}

main() {
    parse_args "$@"

    [ "$(uname -s)" = "Darwin" ] || die "iOS Simulator RSS measurement requires macOS (Darwin)"

    local sim_target
    case "$(uname -m)" in
        arm64|aarch64) sim_target="aarch64-apple-ios-sim" ;;
        x86_64) sim_target="x86_64-apple-ios" ;;
        *) die "unsupported macOS architecture for iOS Simulator: $(uname -m)" ;;
    esac

    require_cmd xcrun
    require_cmd xcodebuild
    require_cmd codesign
    require_cmd openssl
    require_cmd python3
    require_cmd nm
    if [ "$SKIP_BUILD" = "0" ]; then
        require_cmd cargo
        require_cmd rustup
    fi

    xcodebuild -version >/dev/null 2>&1 || die "xcodebuild unavailable; point xcode-select to Xcode.app"
    xcrun --sdk iphonesimulator --show-sdk-path >/dev/null 2>&1 || die "iOS Simulator SDK not found"

    local target_dir="${CARGO_TARGET_DIR}"
    case "$target_dir" in
        /*) ;;
        *) target_dir="${PWD}/${target_dir}" ;;
    esac
    target_dir="${target_dir%/}"

    local profile_dir="$PROFILE"
    local bin_path="${target_dir}/${sim_target}/${profile_dir}/arxiph-autofill-rss-bench"

    if [ "$SKIP_BUILD" = "0" ]; then
        if ! rustup target list --installed | grep -Fxq "$sim_target"; then
            die "Rust target '${sim_target}' is not installed (run: rustup target add ${sim_target})"
        fi
        local build_cmd=(
            cargo build
            -p arxiph-ffi
            --features rss-bench
            --bin arxiph-autofill-rss-bench
            --target "$sim_target"
        )
        case "$PROFILE" in
            debug) ;;
            release) build_cmd+=(--release) ;;
            release-small) build_cmd+=(--profile release-small) ;;
        esac

        log "building arxiph-autofill-rss-bench for ${sim_target} (profile=${PROFILE}, iOS >= ${IOS_MIN_VERSION}, CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS})..."
        (
            cd "$REPO_ROOT"
            unset SDKROOT
            IPHONEOS_DEPLOYMENT_TARGET="$IOS_MIN_VERSION" "${build_cmd[@]}"
        )
    fi

    [ -s "$bin_path" ] || die "expected bench binary missing or empty: ${bin_path}"

    # Verify strict Rune-free, axum-free, and mcp-free isolation inside the AutoFill RSS bench binary.
    if has_any_symbol "$bin_path" '(^|[^A-Za-z0-9_])(_?rmcp|4rmcp|_?axum|4axum|rune_kit|rune_headless|arxiph_app|arxiph_mcp)'; then
        die "forbidden rmcp/axum/rune/desktop symbol detected in ${bin_path}"
    fi

    log "ad-hoc signing ${bin_path}..."
    codesign --force --sign - --timestamp=none "$bin_path" >/dev/null

    local sim_spec sim_mode sim_arg sim_name
    sim_spec="$(resolve_or_select_simulator)" || die "failed to locate or create an iOS Simulator"
    IFS=$'\t' read -r sim_mode sim_arg SIM_RUNTIME sim_name <<<"$sim_spec"

    local rand_suffix
    rand_suffix="$(openssl rand -hex 6)"

    case "$sim_mode" in
        REUSE)
            SIM_UDID="$sim_arg"
            log "reusing booted simulator '${sim_name}' (${SIM_UDID}, ${SIM_RUNTIME})"
            ;;
        BOOT)
            SIM_UDID="$sim_arg"
            log "booting simulator '${sim_name}' (${SIM_UDID}, ${SIM_RUNTIME})..."
            xcrun simctl boot "$SIM_UDID" >/dev/null 2>&1 || true
            xcrun simctl bootstatus "$SIM_UDID" -b >/dev/null 2>&1 || die "simulator ${SIM_UDID} failed to boot"
            ;;
        CREATE)
            log "creating ephemeral simulator arxiph-rss-${rand_suffix} (${sim_arg}, ${SIM_RUNTIME})..."
            SIM_UDID="$(xcrun simctl create "arxiph-rss-${rand_suffix}" "$sim_arg" "$SIM_RUNTIME")"
            [ -n "$SIM_UDID" ] || die "xcrun simctl create returned empty UDID"
            SIM_CREATED=1
            xcrun simctl boot "$SIM_UDID" >/dev/null 2>&1 || true
            xcrun simctl bootstatus "$SIM_UDID" -b >/dev/null 2>&1 || die "simulator ${SIM_UDID} failed to boot"
            ;;
        *)
            die "unexpected simulator mode '${sim_mode}'"
            ;;
    esac

    RUN_DIR="${HOME}/Library/Developer/CoreSimulator/Devices/${SIM_UDID}/data/tmp/arxiph-rss-${rand_suffix}"
    mkdir -p "$RUN_DIR"
    chmod 700 "$RUN_DIR"

    local db_path="${RUN_DIR}/vault.sqlite3"
    local password
    password="$(openssl rand -hex 24)"
    [ -n "$password" ] || die "failed to generate ephemeral bench password"

    run_scenario "seed" "$bin_path" "$db_path" "$password"
    local seed_json="$SCENARIO_JSON"
    local seed_matched="$SCENARIO_MATCHED"

    run_scenario "autofill" "$bin_path" "$db_path" "$password"
    local autofill_json="$SCENARIO_JSON"
    local autofill_matched="$SCENARIO_MATCHED"
    local autofill_pq_alg="$SCENARIO_PQ_ALG"
    local autofill_classical_alg="$SCENARIO_CLASSICAL_ALG"

    run_scenario "save" "$bin_path" "$db_path" "$password"
    local save_json="$SCENARIO_JSON"

    run_scenario "save-queued" "$bin_path" "$db_path" "$password"
    local save_queued_json="$SCENARIO_JSON"

    mkdir -p "$(dirname "$OUT_PATH")"

    python3 - \
        "$OUT_PATH" \
        "$sim_target" \
        "$PROFILE" \
        "$BUDGET_BYTES" \
        "$ITEMS" \
        "$SIM_UDID" \
        "$SIM_RUNTIME" \
        "$seed_json" \
        "$seed_matched" \
        "$autofill_json" \
        "$autofill_matched" \
        "$autofill_pq_alg" \
        "$autofill_classical_alg" \
        "$save_json" \
        "$save_queued_json" <<'PY'
import json
import sys

(
    out_path,
    sim_target,
    profile,
    budget_bytes_s,
    items_s,
    sim_udid,
    sim_runtime,
    seed_json_s,
    seed_matched_s,
    autofill_json_s,
    autofill_matched_s,
    pq_alg_s,
    classical_alg_s,
    save_json_s,
    save_queued_json_s,
) = sys.argv[1:]

budget_bytes = int(budget_bytes_s)
seed_fp = json.loads(seed_json_s)
autofill_fp = json.loads(autofill_json_s)

autofill_peak = int(autofill_fp["lifetime_max_phys_footprint_bytes"])
autofill_rss = int(autofill_fp["resident_size_bytes"])
autofill_cur = int(autofill_fp["phys_footprint_bytes"])
seed_peak = int(seed_fp["lifetime_max_phys_footprint_bytes"])
seed_rss = int(seed_fp["resident_size_bytes"])
seed_cur = int(seed_fp["phys_footprint_bytes"])
save_fp = json.loads(save_json_s)
save_peak = int(save_fp["lifetime_max_phys_footprint_bytes"])
save_rss = int(save_fp["resident_size_bytes"])
save_cur = int(save_fp["phys_footprint_bytes"])
save_queued_fp = json.loads(save_queued_json_s)
save_queued_peak = int(save_queued_fp["lifetime_max_phys_footprint_bytes"])
save_queued_rss = int(save_queued_fp["resident_size_bytes"])
save_queued_cur = int(save_queued_fp["phys_footprint_bytes"])

# Jetsam-accurate pass/fail gate (Wave 7 Contract §2.1 #2 & §6 Seam W7-S2):
# Apple's iOS `memorystatus` / Jetsam daemon enforces `phys_footprint`
# (`TASK_VM_INFO.phys_footprint` / `ledger.phys_footprint`) and excludes clean shared
# dyld-cache mappings counted by `resident_size`. We enforce the 30.00 MiB (31,457,280 B)
# ceiling on `lifetime_max_phys_footprint_bytes` (and post-close `phys_footprint_bytes`)
# while continuing to measure and report `resident_size_bytes` transparently.
peak_ok = autofill_peak <= budget_bytes
post_close_ok = autofill_cur <= budget_bytes
rss_ok = autofill_rss <= budget_bytes
save_ok = save_peak <= budget_bytes and save_cur <= budget_bytes
save_queued_ok = save_queued_peak <= budget_bytes and save_queued_cur <= budget_bytes
passed = peak_ok and post_close_ok and save_ok and save_queued_ok

mib = lambda b: b / (1024.0 * 1024.0)

report = {
    "schema_version": 1,
    "target": sim_target,
    "profile": profile,
    "enforced_metric": "lifetime_max_phys_footprint_bytes",
    "budget_bytes": budget_bytes,
    "budget_mib": round(mib(budget_bytes), 2),
    "seeded_items": int(items_s),
    "simulator": {
        "udid": sim_udid,
        "runtime": sim_runtime,
    },
    "seed": {
        "pid": seed_fp["pid"],
        "seeded_count": int(seed_matched_s),
        "lifetime_max_phys_footprint_bytes": seed_peak,
        "peak_phys_footprint_bytes": seed_peak,
        "phys_footprint_bytes": seed_cur,
        "post_close_phys_footprint_bytes": seed_cur,
        "resident_size_bytes": seed_rss,
        "peak_resident_size_bytes": seed_rss,
        "lifetime_max_phys_footprint_mib": round(mib(seed_peak), 2),
        "post_close_phys_footprint_mib": round(mib(seed_cur), 2),
        "resident_size_mib": round(mib(seed_rss), 2),
    },
    "autofill": {
        "pid": autofill_fp["pid"],
        "matched_credentials": int(autofill_matched_s),
        "pq_passkey_cose_alg": int(pq_alg_s),
        "classical_passkey_cose_alg": int(classical_alg_s),
        "lifetime_max_phys_footprint_bytes": autofill_peak,
        "peak_phys_footprint_bytes": autofill_peak,
        "phys_footprint_bytes": autofill_cur,
        "post_close_phys_footprint_bytes": autofill_cur,
        "resident_size_bytes": autofill_rss,
        "peak_resident_size_bytes": autofill_rss,
        "lifetime_max_phys_footprint_mib": round(mib(autofill_peak), 2),
        "post_close_phys_footprint_mib": round(mib(autofill_cur), 2),
        "resident_size_mib": round(mib(autofill_rss), 2),
        "peak_within_budget": peak_ok,
        "post_close_within_budget": post_close_ok,
        "resident_within_budget": rss_ok,
    },
    "save": {
        "pid": save_fp["pid"],
        "lifetime_max_phys_footprint_bytes": save_peak,
        "peak_phys_footprint_bytes": save_peak,
        "phys_footprint_bytes": save_cur,
        "post_close_phys_footprint_bytes": save_cur,
        "resident_size_bytes": save_rss,
        "lifetime_max_phys_footprint_mib": round(mib(save_peak), 2),
        "post_close_phys_footprint_mib": round(mib(save_cur), 2),
        "resident_size_mib": round(mib(save_rss), 2),
        "within_budget": save_ok,
    },
    "save_queued": {
        "pid": save_queued_fp["pid"],
        "lifetime_max_phys_footprint_bytes": save_queued_peak,
        "peak_phys_footprint_bytes": save_queued_peak,
        "phys_footprint_bytes": save_queued_cur,
        "post_close_phys_footprint_bytes": save_queued_cur,
        "resident_size_bytes": save_queued_rss,
        "lifetime_max_phys_footprint_mib": round(mib(save_queued_peak), 2),
        "post_close_phys_footprint_mib": round(mib(save_queued_cur), 2),
        "resident_size_mib": round(mib(save_queued_rss), 2),
        "within_budget": save_queued_ok,
    },
    "budget_passed": passed,
}

with open(out_path, "w", encoding="utf-8") as fp:
    json.dump(report, fp, indent=2, sort_keys=True)
    fp.write("\n")

print("")
print("Arxiph iOS AutoFill Extension Memory Budget Report")
print("====================================================")
print(f"Profile:         {profile}")
print(f"Budget Ceiling:  {budget_bytes:,} B ({mib(budget_bytes):.2f} MiB) [enforced: phys_footprint / Jetsam]")
print(f"Seeded Items:    {int(items_s)} (matched={int(autofill_matched_s)}, PQ={int(pq_alg_s)}, Classical={int(classical_alg_s)})")
print("")
print(f"{'Scenario':<12} {'Peak phys_footprint':>24} {'Post-Close phys':>22} {'Resident Size (info)':>24}")
print("-" * 86)
print(
    f"{'seed':<12} {seed_peak:>12,} B ({mib(seed_peak):5.2f} MiB) "
    f"{seed_cur:>10,} B ({mib(seed_cur):5.2f} MiB) {seed_rss:>12,} B ({mib(seed_rss):5.2f} MiB)"
)
print(
    f"{'autofill':<12} {autofill_peak:>12,} B ({mib(autofill_peak):5.2f} MiB) "
    f"{autofill_cur:>10,} B ({mib(autofill_cur):5.2f} MiB) {autofill_rss:>12,} B ({mib(autofill_rss):5.2f} MiB)"
)
print(
    f"{'save':<12} {save_peak:>12,} B ({mib(save_peak):5.2f} MiB) "
    f"{save_cur:>10,} B ({mib(save_cur):5.2f} MiB) {save_rss:>12,} B ({mib(save_rss):5.2f} MiB)"
)
print(
    f"{'save-queued':<12} {save_queued_peak:>12,} B ({mib(save_queued_peak):5.2f} MiB) "
    f"{save_queued_cur:>10,} B ({mib(save_queued_cur):5.2f} MiB) {save_queued_rss:>12,} B ({mib(save_queued_rss):5.2f} MiB)"
)
print("")
print(f"Report written: {out_path}")

if not save_queued_ok:
    sys.stderr.write(
        f"FAIL: save-queued phys_footprint exceeded {budget_bytes:,} B ({mib(budget_bytes):.2f} MiB): "
        f"peak={save_queued_peak:,} B ({mib(save_queued_peak):.2f} MiB), post_close={save_queued_cur:,} B ({mib(save_queued_cur):.2f} MiB)\n"
    )
    sys.exit(1)

if not save_ok:
    sys.stderr.write(
        f"FAIL: save-password phys_footprint exceeded {budget_bytes:,} B ({mib(budget_bytes):.2f} MiB): "
        f"peak={save_peak:,} B ({mib(save_peak):.2f} MiB), post_close={save_cur:,} B ({mib(save_cur):.2f} MiB)\n"
    )
    sys.exit(1)

if not passed:
    sys.stderr.write(
        f"FAIL: autofill phys_footprint exceeded {budget_bytes:,} B ({mib(budget_bytes):.2f} MiB) Jetsam ceiling: "
        f"peak_phys_footprint={autofill_peak:,} B ({mib(autofill_peak):.2f} MiB), "
        f"post_close_phys_footprint={autofill_cur:,} B ({mib(autofill_cur):.2f} MiB), "
        f"informational resident_size={autofill_rss:,} B ({mib(autofill_rss):.2f} MiB)\n"
    )
    sys.exit(1)

print(
    f"PASS: autofill peak phys_footprint ({mib(autofill_peak):.2f} MiB) and post-close phys_footprint "
    f"({mib(autofill_cur):.2f} MiB) are within the {mib(budget_bytes):.2f} MiB Jetsam budget "
    f"(informational resident_size: {mib(autofill_rss):.2f} MiB; includes clean shared dyld cache)."
)
PY
}

main "$@"
