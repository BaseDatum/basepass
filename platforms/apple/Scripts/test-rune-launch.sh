#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Build and verify BasePass's Rune GPU UI launch on macOS and/or iOS Simulator (BP-42 / Seam W6-S4).
#
# Usage:
#   platforms/apple/Scripts/test-rune-launch.sh [--macos] [--ios-sim] [--profile debug|release] [--scene <name>]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${APPLE_DIR}/../.." && pwd -P)"

# Enforce shared-Mac workspace build discipline.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

RUN_MACOS=0
RUN_IOS_SIM=0
PROFILE="debug"
LAUNCH_SCENE="responsive-phone-list"
IOS_MIN_VERSION="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
BUNDLE_ID="io.basepass.rune.sim"

SIM_UDID=""
SIM_CREATED=0
SIM_RUNTIME=""
LAUNCHED_BUNDLE=""

log() {
    printf 'test-rune-launch: %s\n' "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

cleanup() {
    if [ -n "$LAUNCHED_BUNDLE" ] && [ -n "$SIM_UDID" ]; then
        xcrun simctl terminate "$SIM_UDID" "$LAUNCHED_BUNDLE" >/dev/null 2>&1 || true
    fi
    if [ "$SIM_CREATED" = "1" ] && [ -n "$SIM_UDID" ]; then
        xcrun simctl shutdown "$SIM_UDID" >/dev/null 2>&1 || true
        xcrun simctl delete "$SIM_UDID" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
    cat <<'EOF'
Usage: platforms/apple/Scripts/test-rune-launch.sh [OPTIONS]

Verifies BasePass Rune launch health on macOS and/or iOS Simulator:
  --macos     Build `basepass-app` (`--features tooling`), run `apple_rune_launch` integration
              tests, and verify `--list-scenes`, `--scene workspace-dark --tree`, and
              `--scene responsive-phone-list --tree` exit cleanly with 0 key warnings.
  --ios-sim   Build standalone `basepass-ios-sim` (`--features ios-sim`, `aarch64-apple-ios-sim`),
              assemble `target/apple/BasePassRuneSim.app` (`RuneIosSceneDelegate`), ad-hoc sign,
              install & launch via `xcrun simctl`, verify process stays alive with zero crash
              reports, capture `target/apple/rune-ios-sim-launch.png`, and terminate cleanly.

If neither `--macos` nor `--ios-sim` is passed, both modes run sequentially.

Options:
  --macos                   Run macOS Rune launch verification
  --ios-sim                 Run iOS Simulator standalone Rune launch verification
  --profile <debug|release> Cargo build profile (default: debug)
  --scene <name>            Initial `BASEPASS_LAUNCH_SCENE` for iOS Simulator (default: responsive-phone-list)
  -h, --help                Show this help text
EOF
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --macos)
                RUN_MACOS=1
                shift
                ;;
            --ios-sim)
                RUN_IOS_SIM=1
                shift
                ;;
            --profile)
                [ "$#" -ge 2 ] || die "--profile requires debug or release"
                PROFILE="$2"
                shift 2
                ;;
            --profile=*)
                PROFILE="${1#--profile=}"
                shift
                ;;
            --scene)
                [ "$#" -ge 2 ] || die "--scene requires a scene name"
                LAUNCH_SCENE="$2"
                shift 2
                ;;
            --scene=*)
                LAUNCH_SCENE="${1#--scene=}"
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

    if [ "$RUN_MACOS" = "0" ] && [ "$RUN_IOS_SIM" = "0" ]; then
        RUN_MACOS=1
        RUN_IOS_SIM=1
    fi

    case "$PROFILE" in
        debug|release) ;;
        *) die "invalid --profile '${PROFILE}' (expected debug or release)" ;;
    esac
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found in PATH: $1"
}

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
    return "iPhone" in str(name_or_id or "")

devices_by_rt = simctl_json("devices").get("devices", {})
booted = []
available = []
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
            booted.append(entry)
        else:
            available.append(entry)

if booted:
    _, name, udid, rt_id = max(booted)
    print(f"REUSE\t{udid}\t{rt_id}\t{name}")
    sys.exit(0)

if available:
    _, name, udid, rt_id = max(available)
    print(f"BOOT\t{udid}\t{rt_id}\t{name}")
    sys.exit(0)

runtimes = [
    r for r in simctl_json("runtimes").get("runtimes", [])
    if (r.get("isAvailable") is True or r.get("availability") == "(available)")
    and (r.get("platform") == "iOS" or str(r.get("identifier", "")).startswith("com.apple.CoreSimulator.SimRuntime.iOS-"))
]
if not runtimes:
    sys.stderr.write("no available iOS Simulator runtime found\n")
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

run_macos_launch() {
    local target_dir="$1"
    local out_dir="${REPO_ROOT}/target/apple"
    mkdir -p "$out_dir"

    local build_cmd=(cargo build -p basepass-app --bin basepass-app --features tooling)
    local test_cmd=(cargo test -p basepass-app --features tooling --test apple_rune_launch)
    if [ "$PROFILE" = "release" ]; then
        build_cmd+=(--release)
        test_cmd+=(--release)
    fi

    log "building basepass-app for macOS (--features tooling, profile=${PROFILE}, CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS})..."
    (
        cd "$REPO_ROOT"
        unset SDKROOT
        "${build_cmd[@]}"
    )

    log "running macOS Rune launch integration tests (apple_rune_launch)..."
    (
        cd "$REPO_ROOT"
        unset SDKROOT
        "${test_cmd[@]}"
    )

    local app_bin="${target_dir}/${PROFILE}/basepass-app"
    [ -x "$app_bin" ] || die "expected macOS binary not found: ${app_bin}"

    local scenes_out="${out_dir}/macos-scenes.txt"
    local scenes_err="${out_dir}/macos-scenes.err"
    log "verifying basepass-app --list-scenes..."
    RUNE_STRICT_KEYS=1 "$app_bin" --list-scenes >"$scenes_out" 2>"$scenes_err"
    if grep -Eq 'panicked at|duplicate sibling key' "$scenes_err"; then
        cat "$scenes_err" >&2
        die "basepass-app --list-scenes emitted Rune warnings or panic"
    fi
    for req_scene in workspace-dark responsive-phone-list; do
        grep -q "$req_scene" "$scenes_out" || die "scene '${req_scene}' missing from --list-scenes output"
    done

    local pair scene size tree_file err_file
    for pair in "workspace-dark:1180x740" "responsive-phone-list:390x844"; do
        scene="${pair%%:*}"
        size="${pair#*:}"
        tree_file="${out_dir}/macos-${scene}-tree.json"
        err_file="${out_dir}/macos-${scene}.err"
        rm -f "$tree_file" "$err_file"

        log "verifying basepass-app --scene ${scene} --size ${size} --tree ${tree_file}..."
        RUNE_STRICT_KEYS=1 "$app_bin" --scene "$scene" --size "$size" --tree "$tree_file" 2>"$err_file"
        if grep -Eq 'panicked at|duplicate sibling key' "$err_file"; then
            cat "$err_file" >&2
            die "basepass-app --scene ${scene} emitted Rune warnings or panic"
        fi
        [ -s "$tree_file" ] || die "empty tree JSON output for scene ${scene}"
        python3 -m json.tool "$tree_file" >/dev/null || die "invalid JSON in ${tree_file}"
    done

    log "PASS: macOS Rune launch tests and headless tree verification succeeded."
}

run_ios_sim_launch() {
    local target_dir="$1"
    local sim_target
    case "$(uname -m)" in
        arm64|aarch64) sim_target="aarch64-apple-ios-sim" ;;
        x86_64) sim_target="x86_64-apple-ios" ;;
        *) die "unsupported macOS architecture for iOS Simulator: $(uname -m)" ;;
    esac

    require_cmd xcrun
    require_cmd xcodebuild
    require_cmd codesign
    require_cmd plutil
    require_cmd rustup

    xcodebuild -version >/dev/null 2>&1 || die "xcodebuild unavailable; point xcode-select to Xcode.app"
    xcrun --sdk iphonesimulator --show-sdk-path >/dev/null 2>&1 || die "iOS Simulator SDK not found"
    if ! rustup target list --installed | grep -Fxq "$sim_target"; then
        die "Rust target '${sim_target}' is not installed (run: rustup target add ${sim_target})"
    fi

    local build_cmd=(
        cargo build
        -p basepass-app
        --bin basepass-ios-sim
        --features ios-sim
        --target "$sim_target"
    )
    if [ "$PROFILE" = "release" ]; then
        build_cmd+=(--release)
    fi

    log "building basepass-ios-sim for ${sim_target} (--features ios-sim, profile=${PROFILE}, iOS >= ${IOS_MIN_VERSION})..."
    (
        cd "$REPO_ROOT"
        unset SDKROOT
        IPHONEOS_DEPLOYMENT_TARGET="$IOS_MIN_VERSION" "${build_cmd[@]}"
    )

    local exec_src="${target_dir}/${sim_target}/${PROFILE}/basepass-ios-sim"
    [ -s "$exec_src" ] || die "expected iOS Simulator binary missing or empty: ${exec_src}"

    local out_dir="${REPO_ROOT}/target/apple"
    local app_dir="${out_dir}/BasePassRuneSim.app"
    rm -rf "$app_dir"
    mkdir -p "$app_dir"

    cp "$exec_src" "${app_dir}/basepass-ios-sim"
    chmod +x "${app_dir}/basepass-ios-sim"
    printf 'APPL????' >"${app_dir}/PkgInfo"

    local req_caps
    if [ "$sim_target" = "x86_64-apple-ios" ]; then
        req_caps='        <string>metal</string>'
    else
        req_caps='        <string>arm64</string>
        <string>metal</string>'
    fi

    cat >"${app_dir}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>BasePass Rune Sim</string>
    <key>CFBundleExecutable</key>
    <string>basepass-ios-sim</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>BasePassRuneSim</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>${IOS_MIN_VERSION}</string>
    <key>CADisableMinimumFrameDurationOnPhone</key>
    <true/>
    <key>UIApplicationSupportsIndirectInputEvents</key>
    <true/>
    <key>UIApplicationSceneManifest</key>
    <dict>
        <key>UIApplicationSupportsMultipleScenes</key>
        <false/>
        <key>UISceneConfigurations</key>
        <dict>
            <key>UIWindowSceneSessionRoleApplication</key>
            <array>
                <dict>
                    <key>UISceneConfigurationName</key>
                    <string>Default Configuration</string>
                    <key>UISceneDelegateClassName</key>
                    <string>RuneIosSceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
    <key>UIDeviceFamily</key>
    <array>
        <integer>1</integer>
        <integer>2</integer>
    </array>
    <key>UILaunchScreen</key>
    <dict/>
    <key>UIRequiredDeviceCapabilities</key>
    <array>
${req_caps}
    </array>
    <key>UISupportedInterfaceOrientations</key>
    <array>
        <string>UIInterfaceOrientationPortrait</string>
        <string>UIInterfaceOrientationLandscapeLeft</string>
        <string>UIInterfaceOrientationLandscapeRight</string>
    </array>
    <key>UISupportedInterfaceOrientations~ipad</key>
    <array>
        <string>UIInterfaceOrientationPortrait</string>
        <string>UIInterfaceOrientationPortraitUpsideDown</string>
        <string>UIInterfaceOrientationLandscapeLeft</string>
        <string>UIInterfaceOrientationLandscapeRight</string>
    </array>
</dict>
</plist>
EOF

    cat >"${app_dir}/PrivacyInfo.xcprivacy" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyTracking</key>
    <false/>
    <key>NSPrivacyTrackingDomains</key>
    <array/>
    <key>NSPrivacyCollectedDataTypes</key>
    <array/>
    <key>NSPrivacyAccessedAPITypes</key>
    <array/>
</dict>
</plist>
EOF

    plutil -lint "${app_dir}/Info.plist" >/dev/null
    plutil -lint "${app_dir}/PrivacyInfo.xcprivacy" >/dev/null

    log "ad-hoc signing ${app_dir}..."
    codesign --force --sign - --timestamp=none "$app_dir" >/dev/null
    codesign --verify --strict "$app_dir"

    local sim_spec sim_mode sim_arg sim_name
    sim_spec="$(resolve_or_select_simulator)" || die "failed to locate or create an iOS Simulator"
    IFS=$'\t' read -r sim_mode sim_arg SIM_RUNTIME sim_name <<<"$sim_spec"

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
            local rand_suffix
            rand_suffix="$(openssl rand -hex 6)"
            log "creating ephemeral simulator basepass-rune-${rand_suffix} (${sim_arg}, ${SIM_RUNTIME})..."
            SIM_UDID="$(xcrun simctl create "basepass-rune-${rand_suffix}" "$sim_arg" "$SIM_RUNTIME")"
            [ -n "$SIM_UDID" ] || die "xcrun simctl create returned empty UDID"
            SIM_CREATED=1
            xcrun simctl boot "$SIM_UDID" >/dev/null 2>&1 || true
            xcrun simctl bootstatus "$SIM_UDID" -b >/dev/null 2>&1 || die "simulator ${SIM_UDID} failed to boot"
            ;;
        *)
            die "unexpected simulator mode '${sim_mode}'"
            ;;
    esac

    local launch_epoch
    launch_epoch="$(date +%s)"

    log "installing ${app_dir} on simulator ${SIM_UDID}..."
    xcrun simctl install "$SIM_UDID" "$app_dir"

    log "launching ${BUNDLE_ID} (BASEPASS_LAUNCH_SCENE=${LAUNCH_SCENE})..."
    local launch_out
    launch_out="$(
        SIMCTL_CHILD_BASEPASS_LAUNCH_SCENE="$LAUNCH_SCENE" \
        SIMCTL_CHILD_RUNE_STRICT_KEYS=1 \
            xcrun simctl launch --terminate-running-process "$SIM_UDID" "$BUNDLE_ID"
    )"
    LAUNCHED_BUNDLE="$BUNDLE_ID"
    log "simctl launch output: ${launch_out}"

    local launched_pid
    launched_pid="$(printf '%s\n' "$launch_out" | awk -F': ' 'NF>=2 {print $2; exit}' | tr -dc '0-9')"
    [ -n "$launched_pid" ] || die "failed to parse launched PID from: ${launch_out}"

    # Allow UIKit scene connection, Metal layer attachment, and initial frame settle.
    sleep 2

    if ! kill -0 "$launched_pid" 2>/dev/null; then
        die "basepass-ios-sim (pid=${launched_pid}) exited prematurely after launch"
    fi

    # Check DiagnosticReports for any crash report generated since launch.
    local crash_dir="${HOME}/Library/Logs/DiagnosticReports"
    if [ -d "$crash_dir" ]; then
        local recent_crash
        recent_crash="$(python3 - "$crash_dir" "$launch_epoch" <<'PY'
import os, sys
crash_dir, epoch_s = sys.argv[1], int(sys.argv[2])
for entry in sorted(os.listdir(crash_dir)):
    if not entry.startswith("basepass-ios-sim"):
        continue
    full = os.path.join(crash_dir, entry)
    try:
        if os.path.getmtime(full) >= epoch_s - 1:
            print(full)
            break
    except OSError:
        pass
PY
)"
        if [ -n "$recent_crash" ]; then
            die "crash report detected after launch: ${recent_crash}"
        fi
    fi

    local screenshot_path="${out_dir}/rune-ios-sim-launch.png"
    rm -f "$screenshot_path"
    log "capturing iOS Simulator screenshot to ${screenshot_path}..."
    xcrun simctl io "$SIM_UDID" screenshot "$screenshot_path" >/dev/null
    [ -s "$screenshot_path" ] || die "captured simulator screenshot is missing or empty: ${screenshot_path}"

    log "terminating ${BUNDLE_ID} on simulator ${SIM_UDID}..."
    xcrun simctl terminate "$SIM_UDID" "$BUNDLE_ID"
    LAUNCHED_BUNDLE=""

    log "PASS: iOS Simulator Rune launch succeeded (pid=${launched_pid}, screenshot=${screenshot_path})."
}

main() {
    parse_args "$@"

    [ "$(uname -s)" = "Darwin" ] || die "Apple Rune launch tests require macOS (Darwin)"

    require_cmd cargo
    require_cmd python3

    local target_dir="${CARGO_TARGET_DIR}"
    case "$target_dir" in
        /*) ;;
        *) target_dir="${PWD}/${target_dir}" ;;
    esac
    target_dir="${target_dir%/}"

    if [ "$RUN_MACOS" = "1" ]; then
        run_macos_launch "$target_dir"
    fi
    if [ "$RUN_IOS_SIM" = "1" ]; then
        run_ios_sim_launch "$target_dir"
    fi
}

main "$@"
