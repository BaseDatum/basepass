#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Materialize the Gradle wrapper (`gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar`)
# aligned with `platforms/android/gradle/wrapper/gradle-wrapper.properties` (Gradle 9.9.1).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ANDROID_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

command -v gradle >/dev/null 2>&1 || {
    printf 'bootstrap-wrapper: error: gradle not found on PATH (install Gradle 9.1+)\n' >&2
    exit 1
}

(
    cd "${ANDROID_DIR}"
    gradle wrapper --gradle-version 9.9.1 --distribution-type bin --no-configuration-cache
)
