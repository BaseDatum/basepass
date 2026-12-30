// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Anchor file keeping the `CipharxFFI` Xcode framework target valid for `xcodegen generate`
// prior to running `platforms/apple/Scripts/build-xcframework.sh` (which stages
// `Generated/Swift/CipharxFFI.swift` and `Generated/CipharxFFI.xcframework`).

import Foundation

public enum CipharxFFIBuildAnchor: Sendable {
    public static let moduleName = "CipharxFFI"
    public static let cModuleName = "CipharxFFIFFI"
}
