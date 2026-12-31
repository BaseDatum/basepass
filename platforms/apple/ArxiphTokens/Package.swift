// swift-tools-version: 5.9
// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import PackageDescription

let package = Package(
    name: "ArxiphTokens",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "ArxiphTokens",
            targets: ["ArxiphTokens"]
        ),
    ],
    targets: [
        .target(
            name: "ArxiphTokens",
            path: ".",
            exclude: ["Package.swift"],
            sources: ["ArxiphTokens.swift"]
        ),
    ]
)
