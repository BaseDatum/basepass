// swift-tools-version: 5.9
// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import PackageDescription

let package = Package(
    name: "CipharxTokens",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "CipharxTokens",
            targets: ["CipharxTokens"]
        ),
    ],
    targets: [
        .target(
            name: "CipharxTokens",
            path: ".",
            exclude: ["Package.swift"],
            sources: ["CipharxTokens.swift"]
        ),
    ]
)
