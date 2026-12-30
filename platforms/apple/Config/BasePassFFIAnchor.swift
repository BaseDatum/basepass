// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Anchor file keeping the `BasePassFFI` Xcode framework target valid for `xcodegen generate`
// prior to running `platforms/apple/Scripts/build-xcframework.sh` (which stages
// `Generated/Swift/BasePassFFI.swift` and `Generated/BasePassFFI.xcframework`).

import Foundation

public enum BasePassFFIBuildAnchor: Sendable {
    public static let moduleName = "BasePassFFI"
    public static let cModuleName = "BasePassFFIFFI"
}
