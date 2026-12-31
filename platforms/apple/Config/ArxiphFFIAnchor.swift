// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Anchor file keeping the `ArxiphFFI` Xcode framework target valid for `xcodegen generate`
// prior to running `platforms/apple/Scripts/build-xcframework.sh` (which stages
// `Generated/Swift/ArxiphFFI.swift` and `Generated/ArxiphFFI.xcframework`).

import Foundation

public enum ArxiphFFIBuildAnchor: Sendable {
    public static let moduleName = "ArxiphFFI"
    public static let cModuleName = "ArxiphFFIFFI"
}
